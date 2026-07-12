# Platformz

Platformz est une plateforme communautaire de jeux avec interface utilisateur et administration.

## Installation locale

1. Installer les dépendances

```bash
npm install
```

2. Initialiser la base de données

```bash
npm run db-init
```

3. Démarrer le serveur

```bash
npm start
```

## Déploiement sur Railway

1. Créer un projet Railway et connecter le dépôt GitHub.
2. Définir les variables d'environnement sur Railway:
   - `PORT` = `5000`
   - `JWT_SECRET` = `un_secret_sécurisé`
   - `DATABASE_PATH` = `/data/platformz.db`
3. Déployer le service en utilisant le script `npm start`.

Railway détecte automatiquement l'application Node.js via `package.json`.

## Notes

- La base de données SQLite est initialisée automatiquement avant le démarrage du serveur.
- Le compte administrateur par défaut est:
  - login: `admindoudoucristall`
  - mot de passe: `HediFr123!`

---
