# sentinode

[![npm version](https://img.shields.io/npm/v/@ceo_tepe/sentinode.svg)](https://www.npmjs.com/package/@ceo_tepe/sentinode)
[![CI](https://github.com/ceotepe/sentinode/actions/workflows/test.yml/badge.svg)](https://github.com/ceotepe/sentinode/actions)
[![licence](https://img.shields.io/badge/licence-MIT-blue.svg)](./LICENSE)

> 🇬🇧 [English version](./README.md)

Un scanner de sécurité **simple pour les développeurs**, pour les applications
**Node.js**. Il trouve les failles courantes et les manques de durcissement dans
ton code, et sonde ton application en fonctionnement **de façon sûre**, **avant
la mise en production**.

Écrit en TypeScript, livré avec les types, utilisable tel quel depuis du
JavaScript.

```bash
npx @ceo_tepe/sentinode scan ./src
npx @ceo_tepe/sentinode probe http://localhost:3000
```

## Pourquoi

La plupart des outils de sécurité sont soit lourds (plateformes SAST
complètes), soit faits pour des auditeurs. sentinode est pensé pour le
développeur qui veut une réponse rapide et honnête à *« est-ce que j'ai laissé
quelque chose d'évident ouvert avant de déployer ? »* — en CI ou sur son poste,
en quelques secondes, avec une correction claire pour chaque problème trouvé.

## Ce qu'il fait

sentinode a deux modes. Les deux produisent le même type de **résultats**
(gravité, emplacement, explication en langage clair, et une correction concrète).

### 1. `scan` — analyse statique de ton code

Aucune application à lancer. Il lit tes fichiers `.js` / `.ts` et signale :

| Règle | Gravité | Détecte |
|---|---|---|
| `sql-injection` | critique | SQL construit par concaténation / interpolation |
| `command-injection` | critique | `exec`/`execSync` avec une commande dynamique |
| `dangerous-eval` | élevée | `eval` / `new Function` |
| `hardcoded-secret` | élevée/moy. | clés d'API, jetons, clés privées, mots de passe en dur |
| `open-cors` | élevée/moy. | `Access-Control-Allow-Origin: *`, surtout avec credentials |
| `insecure-cookie` | moyenne | cookies sans `httpOnly` / `secure` |
| `tls-verification-disabled` | élevée | `rejectUnauthorized: false` |
| `missing-security-headers` | moyenne | app Express sans `helmet` |
| `missing-rate-limit` | moyenne | aucune limitation de débit |
| `unbounded-body` | faible | `express.json()` sans limite de taille |

### 2. `probe` — vérifications dynamiques sûres sur ton app

Tu le pointes vers ta propre application et il exécute des contrôles
**non destructeurs et bornés** :

- **En-têtes de sécurité** réellement présents sur les réponses (CSP, HSTS,
  nosniff, …).
- **Réflexion d'injection SQL** : envoie une simple apostrophe et regarde si une
  erreur de base de données fuit dans la réponse — un signal fort que l'entrée
  atteint le SQL sans échappement. Il n'envoie jamais de charges destructrices,
  empilées, UNION ou temporisées.
- **Limitation de débit / résilience** : une petite rafale strictement plafonnée
  (≤ 30 requêtes) pour voir si un limiteur se déclenche. C'est un *contrôle*, pas
  un test de charge ni un flood.
- **Fuite d'erreurs** : traces d'appel exposées aux clients.

> **Portée et sûreté.** sentinode sert à tester des applications que **tu
> possèdes ou que tu es autorisé à tester**. `probe` refuse par défaut les cibles
> non locales ; pour un hôte de préproduction que tu contrôles, active-le avec
> `SENTINODE_ALLOW_REMOTE=1`. Il ne réalise **aucune** attaque par déni de
> service, aucune exfiltration de données, ni aucune action destructrice — c'est
> un choix de conception.

## Installation

```bash
# ponctuel
npx @ceo_tepe/sentinode scan .

# ou en dépendance de dev
npm install -D @ceo_tepe/sentinode
```

Nécessite Node.js ≥ 20.

## CLI

```
sentinode scan [dossier]   Analyse statique de ton code (défaut : .)
sentinode probe <url>      Contrôles dynamiques sûrs sur TON app
sentinode list             Liste toutes les règles et sondes

  --json                   JSON exploitable par une machine
  --sarif                  SARIF 2.1.0 (GitHub code scanning)
  --fail-on <grav.>        Sort en 1 si un résultat est >= grav. (défaut : high)
  --only <ids>             N'exécute que ces règles/sondes ou catégories
  --skip <ids>             Ignore celles-ci
  --compact                Une ligne par résultat
  --no-color

scan :  --ignore <fragments>
probe : --paths <liste>  --timeout <ms>  --max-requests <n>
```

### Exemples

```bash
# Faire échouer le build sur tout ce qui est moyen ou pire
sentinode scan ./src --fail-on medium

# Rapport JSON pour un autre outil
sentinode scan . --json > sentinode.json

# Sonder deux endpoints
sentinode probe http://localhost:3000 --paths /,/api/users

# Seulement les règles SQL
sentinode scan . --only sql-injection,command-injection
```

## En intégration continue (CI)

```yaml
# .github/workflows/security.yml
name: security
on: [push, pull_request]
jobs:
  sentinode:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - run: npx @ceo_tepe/sentinode scan . --fail-on high
```

Tu préfères GitHub code scanning ? Produis du SARIF et téléverse-le :

```yaml
      - run: npx @ceo_tepe/sentinode scan . --sarif > sentinode.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: sentinode.sarif }
```

### Adopter sur un projet existant avec une baseline

Un projet existant a souvent des findings déjà revus et acceptés. Une
**baseline** les mémorise pour que la CI n'échoue que sur les *nouveaux* :

```bash
# une fois, en local — écrit le fichier avec les findings actuels :
sentinode scan . --baseline .sentinode-baseline.json
git add .sentinode-baseline.json

# en CI — ne signale que les findings absents de la baseline :
sentinode scan . --baseline .sentinode-baseline.json --fail-on high
```

Les empreintes ignorent les numéros de ligne : un finding ne revient pas quand
le code bouge. Ré-accepte l'état courant avec `--update-baseline`.

## Intégrer dans ton app (tableau de bord + aperçu en direct)

Au-delà de la CLI ponctuelle, sentinode peut tourner **à l'intérieur** de ton
app comme middleware. Il scanne ton code, sonde ton déploiement en marche
(« le domaine »), et sert une **page de tableau de bord** où tu vois chaque
faille et sa correction. Quand tout est au vert, tu bascules un seul interrupteur
pour l'éteindre — aucun code à retirer.

```ts
import express from "express";
import { sentinode } from "@ceo_tepe/sentinode/express";

const app = express();

app.use(sentinode({
  // Éteint en prod par défaut ; ceci l'active. Ou mets SENTINODE_ENABLED=true.
  enabled: process.env.NODE_ENV !== "production" || process.env.SENTINODE_ON === "1",
  scan:  { root: process.cwd() },            // analyse statique de ton code
  probe: { enabled: true, paths: ["/", "/api"] }, // sonde l'origine de CETTE app
  baseline: ".sentinode-baseline.json",      // optionnel : n'affiche que le NOUVEAU
  dashboard: {
    path: "/_sentinode",
    token: process.env.SENTINODE_TOKEN,      // requis en production
  },
}));

app.listen(3000);
// ouvre http://localhost:3000/_sentinode
```

Le tableau de bord liste les failles par gravité avec la correction, montre ce
qui a été scanné et quelle origine a été sondée, et a un bouton **Re-run**. Une
API JSON est sur `<path>/api/report`, et `POST <path>/api/run` relance une
analyse.

Avec `baseline` défini (le même fichier que la CLI), le tableau de bord masque les
findings déjà acceptés et n'affiche que les **nouveaux** — la page dit donc la même
chose que ton gate CI. L'en-tête indique combien ont été masqués, et le rapport
JSON porte un compteur `suppressed`.

![tableau de bord sentinode — vue d'ensemble code + domaine](docs/screenshots/dashboard-overview.jpg)

<details>
<summary>Autres vues</summary>

Une faille dépliée, avec le code fautif, une correction concrète et des liens :

![une faille dépliée avec sa correction](docs/screenshots/dashboard-finding-expanded.jpg)

Le pied de page : éteins sentinode d'un seul interrupteur une fois terminé :

![l'interrupteur de désactivation dans le pied de page](docs/screenshots/dashboard-disable-note.jpg)

</details>

### Analyser le domaine en production

Avec `probe.enabled`, le moniteur contrôle le **déploiement en marche dans
lequel il vit** : en-têtes réellement servis, fuite d'erreurs, limitation de
débit — un aperçu honnête du système réel, pas seulement du code source. Sonder
sa propre origine est autorisé par nature, donc ça marche sur ton domaine de
production. Tout est activable par environnement via la configuration ci-dessous.

### L'éteindre quand c'est bon

Une fois le tableau de bord passé en revue et le nécessaire corrigé, désactive
sentinode sans le désinstaller :

```bash
SENTINODE_ENABLED=false   # interrupteur d'env — le middleware devient inerte
```

ou passe `{ enabled: false }`. Garder le package en place te permet de le
rallumer avant la prochaine release.

### Sûr par défaut

Une liste publique de tes failles serait elle-même une faille, donc le tableau
de bord est volontairement verrouillé :

- **Désactivé en production** sauf activation explicite.
- **Jeton requis** en production (`SENTINODE_TOKEN` ou `dashboard.token`).
- **Local uniquement** en production par défaut (`dashboard.localOnly`) — accès
  via un tunnel SSH vers localhost, ou mets `localOnly: false` une fois le jeton
  en place.
- Servi avec `noindex` / `no-store`.

### Configuration

| Option | Défaut | Override env |
|---|---|---|
| `enabled` | activé, sauf en production | `SENTINODE_ENABLED` |
| `scan.enabled` / `scan.root` | `true` / `cwd()` | — |
| `probe.enabled` / `probe.target` | `true` / origine propre | `SENTINODE_SELF_URL` |
| `probe.paths` | `["/"]` | — |
| `dashboard.enabled` / `dashboard.path` | `true` / `/_sentinode` | — |
| `dashboard.token` | — | `SENTINODE_TOKEN` |
| `dashboard.localOnly` | `true` en prod | — |
| `runOnStart` | `true` | — |
| `intervalMs` | `0` (aucune planification) | — |
| `failOn` | `high` | — |

Pas sur Express ? Utilise le cœur indépendant du framework :

```ts
import { createMonitor, handle } from "@ceo_tepe/sentinode";
const monitor = createMonitor({ /* config */ });
// Dans ton gestionnaire de requête, appelle handle(monitor, requestInfo) et renvoie le résultat.
```

## API programmatique

```ts
import { scan, probe, formatConsole, exitCodeFor } from "@ceo_tepe/sentinode";

const result = scan({ root: "./src" });
console.log(formatConsole(result));
process.exit(exitCodeFor(result.findings, "high"));

const dyn = await probe({ baseUrl: "http://localhost:3000", paths: ["/", "/api"] });
```

## Ce que sentinode n'est pas

- Pas un remplacement d'un pentest ou d'un audit professionnel.
- Pas un scanner de dépendances/CVE — utilise `npm audit` / Dependabot en plus.
- Pas exhaustif : il attrape les erreurs *courantes et évidentes*, avec un fort
  rapport signal/bruit. Un scan propre veut dire « pas de trou évident », pas
  « prouvé sûr ».

Vois-le comme une première passe rapide qui attrape les erreurs à l'origine de
la plupart des incidents réels.

## Contribuer

Issues et PR bienvenues — surtout de nouvelles règles et sondes. Une règle est un
petit objet avec une méthode `check(file)` ; une sonde implémente `run(ctx)`.
Regarde `src/rules/` et `src/probes/` comme exemples, et ajoute un test dans
`test/`.

```bash
npm install
npm test
npm run build
```

## Licence

MIT © ceotepe
