# gamehot status runner

Queries game servers listed on gamehot.net with [GameDig](https://github.com/gamedig/node-gamedig)
and reports players online, max slots and map back to the site. Runs every 15 minutes on GitHub Actions.

Setup (in a separate **public** repository, so Actions minutes are free):

1. Copy this folder's contents to the repository root (`run.mjs`, `quic.mjs`, `package.json`, `package-lock.json`, `.github/`).
2. Settings -> Secrets and variables -> Actions -> New secret `CRON_SECRET`: the same value as the
   Worker's `CRON_SECRET`.
3. Actions tab -> "Server status" -> Run workflow, to test once.

Local run: `npm ci && CRON_SECRET=... GAMEHOT_URL=http://localhost:4321 npm start`

Hytale (`quic.mjs`): the HyQuery plugin answers a player-count query on the game port (UDP 5520);
then the Nitrado Query plugin (5523, via GameDig); without either, a QUIC handshake to the game port
that gets an answer marks the server online with players "not reported".
