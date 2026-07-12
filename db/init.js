require('dotenv').config();
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const bcrypt = require('bcryptjs');

const dbPath = process.env.DATABASE_PATH || path.join(__dirname, 'platformz.db');

// Créer la base de données
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) console.error(err);
  else console.log('✓ Connecté à la base de données SQLite');
});

// Initialiser les schémas
db.serialize(() => {
  // Table des utilisateurs
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      is_admin BOOLEAN DEFAULT 0,
      status TEXT DEFAULT 'pending',
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      validated_at DATETIME,
      gems INTEGER DEFAULT 0,
      coins INTEGER DEFAULT 0
    )
  `);

  // Table des sessions
  db.run(`
    CREATE TABLE IF NOT EXISTS sessions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      token TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      expires_at DATETIME NOT NULL,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )
  `);

  // Table des jeux
  db.run(`
    CREATE TABLE IF NOT EXISTS games (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      description TEXT,
      creator_id INTEGER NOT NULL,
      game_type TEXT NOT NULL,
      html_content TEXT,
      modifications_count INTEGER DEFAULT 0,
      max_modifications INTEGER DEFAULT 10,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(creator_id) REFERENCES users(id)
    )
  `);

  // Table des scores
  db.run(`
    CREATE TABLE IF NOT EXISTS scores (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      game_id INTEGER NOT NULL,
      score INTEGER NOT NULL,
      level INTEGER DEFAULT 1,
      xp INTEGER DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id),
      FOREIGN KEY(game_id) REFERENCES games(id)
    )
  `);

  // Table des permissions utilisateur
  db.run(`
    CREATE TABLE IF NOT EXISTS user_permissions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      can_create_games BOOLEAN DEFAULT 0,
      max_games INTEGER DEFAULT 0,
      max_game_attempts INTEGER DEFAULT 5,
      can_upload_skins BOOLEAN DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )
  `);

  // Table des bonuses
  db.run(`
    CREATE TABLE IF NOT EXISTS bonuses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      bonus_type TEXT NOT NULL,
      bonus_value INTEGER NOT NULL,
      expires_at DATETIME,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )
  `);

  // Table des gifts
  db.run(`
    CREATE TABLE IF NOT EXISTS gifts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      gift_name TEXT NOT NULL,
      gift_value INTEGER NOT NULL,
      is_claimed BOOLEAN DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      claimed_at DATETIME,
      FOREIGN KEY(user_id) REFERENCES users(id)
    )
  `);

  // Créer l'admin par défaut
  const adminUsername = 'admindoudoucristall';
  const adminEmail = 'admin@platformz.local';
  const adminPassword = 'HediFr123!';
  const adminPasswordHash = bcrypt.hashSync(adminPassword, 10);

  db.get('SELECT id FROM users WHERE username = ?', [adminUsername], (err, row) => {
    if (err) console.error(err);
    if (!row) {
      const now = new Date();
      db.run(
        `INSERT INTO users (username, email, password_hash, is_admin, status, validated_at) 
         VALUES (?, ?, ?, 1, 'active', ?)`,
        [adminUsername, adminEmail, adminPasswordHash, now],
        function(err) {
          if (err) console.error(err);
          else console.log('✓ Admin créé: admindoudoucristall');
          
          // Créer les permissions admin
          db.run(
            `INSERT INTO user_permissions (user_id, can_create_games, max_games, max_game_attempts, can_upload_skins)
             VALUES (?, 1, 999, 999, 1)`,
            [this.lastID]
          );
        }
      );
    }
  });

  console.log('✓ Schémas de base de données créés');
  db.close(() => console.log('✓ Base de données initialisée'));
});

module.exports = db;
