const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
const bodyParser = require('body-parser');

const app = express();
const PORT = process.env.PORT || 5000;

// Configuration
require('dotenv').config();
const JWT_SECRET = process.env.JWT_SECRET || 'your_secret_key_change_in_production';

// Middleware
app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, '../frontend')));

// Base de données
const dbPath = process.env.DATABASE_PATH || path.join(__dirname, '../db/platformz.db');
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) console.error('Erreur BD:', err);
  else console.log('✓ Connecté à la base de données:', dbPath);
});

// Middleware d'authentification
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: 'Token requis' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Token invalide' });
    req.user = user;
    next();
  });
};

// ==================== ROUTES AUTHENTIFICATION ====================

// Inscription
app.post('/api/auth/register', (req, res) => {
  const { username, email, password } = req.body;

  if (!username || !email || !password) {
    return res.status(400).json({ error: 'Tous les champs sont requis' });
  }

  const passwordHash = bcrypt.hashSync(password, 10);
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000); // 24h

  db.run(
    `INSERT INTO users (username, email, password_hash, status) VALUES (?, ?, ?, 'pending')`,
    [username, email, passwordHash],
    function(err) {
      if (err) {
        if (err.message.includes('UNIQUE')) {
          return res.status(409).json({ error: 'Utilisateur ou email déjà existant' });
        }
        return res.status(500).json({ error: 'Erreur lors de l\'inscription' });
      }

      const token = jwt.sign(
        { id: this.lastID, username, is_admin: false },
        JWT_SECRET,
        { expiresIn: '24h' }
      );

      // Créer les permissions par défaut
      db.run(
        `INSERT INTO user_permissions (user_id, can_create_games, max_games, max_game_attempts)
         VALUES (?, 0, 0, 0)`
      , [this.lastID]);

      res.status(201).json({
        message: 'Inscription réussie. Validation admin en attente.',
        token,
        user: { id: this.lastID, username, email }
      });
    }
  );
});

// Connexion
app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Nom d\'utilisateur et mot de passe requis' });
  }

  db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
    if (err) return res.status(500).json({ error: 'Erreur serveur' });
    if (!user) return res.status(401).json({ error: 'Identifiants invalides' });

    const passwordMatch = bcrypt.compareSync(password, user.password_hash);
    if (!passwordMatch) return res.status(401).json({ error: 'Identifiants invalides' });

    // Vérifier le statut
    if (user.status === 'pending' && !user.is_admin) {
      return res.status(403).json({
        error: 'Votre compte est en attente de validation par un administrateur.',
        status: 'pending'
      });
    }

    const token = jwt.sign(
      { id: user.id, username: user.username, is_admin: user.is_admin },
      JWT_SECRET,
      { expiresIn: '7d' }
    );

    res.json({
      message: 'Connexion réussie',
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        is_admin: user.is_admin,
        gems: user.gems,
        coins: user.coins
      }
    });
  });
});

// ==================== ROUTES ADMIN ====================

// Obtenir tous les utilisateurs
app.get('/api/admin/users', authenticateToken, (req, res) => {
  if (!req.user.is_admin) {
    return res.status(403).json({ error: 'Accès refusé' });
  }

  db.all(`
    SELECT u.id, u.username, u.email, u.status, u.is_admin, u.gems, u.coins,
           u.created_at, u.validated_at
    FROM users u
  `, (err, users) => {
    if (err) return res.status(500).json({ error: 'Erreur serveur' });
    res.json(users);
  });
});

// Valider un utilisateur
app.post('/api/admin/users/:id/validate', authenticateToken, (req, res) => {
  if (!req.user.is_admin) {
    return res.status(403).json({ error: 'Accès refusé' });
  }

  const now = new Date();
  db.run(
    'UPDATE users SET status = ?, validated_at = ? WHERE id = ?',
    ['active', now, req.params.id],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ message: 'Utilisateur validé' });
    }
  );
});

// Révoquer un utilisateur
app.post('/api/admin/users/:id/revoke', authenticateToken, (req, res) => {
  if (!req.user.is_admin) {
    return res.status(403).json({ error: 'Accès refusé' });
  }

  db.run(
    'UPDATE users SET status = ? WHERE id = ?',
    ['revoked', req.params.id],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ message: 'Utilisateur révoqué' });
    }
  );
});

// Modifier les permissions d'un utilisateur
app.post('/api/admin/users/:id/permissions', authenticateToken, (req, res) => {
  if (!req.user.is_admin) {
    return res.status(403).json({ error: 'Accès refusé' });
  }

  const { can_create_games, max_games, max_game_attempts } = req.body;
  const userId = req.params.id;

  db.run(
    `UPDATE user_permissions 
     SET can_create_games = ?, max_games = ?, max_game_attempts = ?
     WHERE user_id = ?`,
    [can_create_games ? 1 : 0, max_games || 0, max_game_attempts || 0, userId],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ message: 'Permissions mises à jour' });
    }
  );
});

// Ajouter des gems/coins
app.post('/api/admin/users/:id/rewards', authenticateToken, (req, res) => {
  if (!req.user.is_admin) {
    return res.status(403).json({ error: 'Accès refusé' });
  }

  const { gems, coins } = req.body;
  const userId = req.params.id;

  db.run(
    `UPDATE users SET gems = gems + ?, coins = coins + ? WHERE id = ?`,
    [gems || 0, coins || 0, userId],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ message: 'Récompenses ajoutées' });
    }
  );
});

// Ajouter un gift
app.post('/api/admin/users/:id/gift', authenticateToken, (req, res) => {
  if (!req.user.is_admin) {
    return res.status(403).json({ error: 'Accès refusé' });
  }

  const { gift_name, gift_value } = req.body;
  const userId = req.params.id;

  db.run(
    `INSERT INTO gifts (user_id, gift_name, gift_value) VALUES (?, ?, ?)`,
    [userId, gift_name, gift_value],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ message: 'Gift ajouté' });
    }
  );
});

// ==================== ROUTES UTILISATEUR ====================

// Obtenir le profil utilisateur
app.get('/api/user/profile', authenticateToken, (req, res) => {
  db.get(
    `SELECT u.*, up.* FROM users u
     LEFT JOIN user_permissions up ON u.id = up.user_id
     WHERE u.id = ?`,
    [req.user.id],
    (err, user) => {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json(user);
    }
  );
});

// Obtenir les scores de l'utilisateur
app.get('/api/user/scores', authenticateToken, (req, res) => {
  db.all(
    `SELECT s.*, g.title FROM scores s
     JOIN games g ON s.game_id = g.id
     WHERE s.user_id = ? ORDER BY s.created_at DESC`,
    [req.user.id],
    (err, scores) => {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json(scores);
    }
  );
});

// Obtenir les gifts de l'utilisateur
app.get('/api/user/gifts', authenticateToken, (req, res) => {
  db.all(
    'SELECT * FROM gifts WHERE user_id = ? ORDER BY created_at DESC',
    [req.user.id],
    (err, gifts) => {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json(gifts);
    }
  );
});

// Réclamer un gift
app.post('/api/user/gifts/:id/claim', authenticateToken, (req, res) => {
  const now = new Date();
  db.run(
    `UPDATE gifts SET is_claimed = 1, claimed_at = ? WHERE id = ? AND user_id = ?`,
    [now, req.params.id, req.user.id],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ message: 'Gift réclamé' });
    }
  );
});

// ==================== ROUTES LEADERBOARD ====================

// Obtenir le classement global
app.get('/api/leaderboard', (req, res) => {
  db.all(
    `SELECT u.id, u.username, COUNT(s.id) as games_played, 
            MAX(s.score) as best_score, AVG(s.score) as avg_score,
            SUM(s.xp) as total_xp
     FROM users u
     LEFT JOIN scores s ON u.id = s.user_id
     WHERE u.status = 'active'
     GROUP BY u.id
     ORDER BY total_xp DESC
     LIMIT 100`,
    (err, leaderboard) => {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json(leaderboard);
    }
  );
});

// Obtenir le classement par jeu
app.get('/api/leaderboard/game/:gameId', (req, res) => {
  db.all(
    `SELECT u.username, s.score, s.level, s.xp, s.created_at
     FROM scores s
     JOIN users u ON s.user_id = u.id
     WHERE s.game_id = ? AND u.status = 'active'
     ORDER BY s.score DESC
     LIMIT 50`,
    [req.params.gameId],
    (err, scores) => {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json(scores);
    }
  );
});

// ==================== ROUTES JEUX ====================

// Obtenir tous les jeux
app.get('/api/games', (req, res) => {
  db.all(
    `SELECT g.*, u.username as creator FROM games g
     JOIN users u ON g.creator_id = u.id
     ORDER BY g.created_at DESC`,
    (err, games) => {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json(games);
    }
  );
});

// Créer un jeu
app.post('/api/games', authenticateToken, (req, res) => {
  const { title, description, game_type, html_content } = req.body;

  db.get(
    'SELECT * FROM user_permissions WHERE user_id = ?',
    [req.user.id],
    (err, perms) => {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      if (!perms || !perms.can_create_games) {
        return res.status(403).json({ error: 'Permission refusée' });
      }

      db.run(
        `INSERT INTO games (title, description, creator_id, game_type, html_content)
         VALUES (?, ?, ?, ?, ?)`,
        [title, description, req.user.id, game_type, html_content],
        function(err) {
          if (err) return res.status(500).json({ error: 'Erreur serveur' });
          res.status(201).json({ id: this.lastID, message: 'Jeu créé' });
        }
      );
    }
  );
});

// Soumettre un score
app.post('/api/games/:gameId/score', authenticateToken, (req, res) => {
  const { score, level, xp } = req.body;
  const { gameId } = req.params;

  db.run(
    `INSERT INTO scores (user_id, game_id, score, level, xp) VALUES (?, ?, ?, ?, ?)`,
    [req.user.id, gameId, score, level || 1, xp || 0],
    function(err) {
      if (err) return res.status(500).json({ error: 'Erreur serveur' });
      res.json({ message: 'Score enregistré' });
    }
  );
});

// Démarrer le serveur
app.listen(PORT, () => {
  console.log(`✓ Serveur lancé sur http://localhost:${PORT}`);
});

module.exports = app;
