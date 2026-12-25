# sentinode

> 🇬🇧 [English version](./README.md)

Un scanner de sécurité **simple pour les développeurs**, pour les applications
**Node.js**. Il trouve les failles courantes et les manques de durcissement dans
ton code, et sonde ton application en fonctionnement **de façon sûre**, **avant
la mise en production**.

Écrit en TypeScript, livré avec les types, utilisable tel quel depuis du
JavaScript.

```bash
npx @ceotepe/sentinode scan ./src
npx @ceotepe/sentinode probe http://localhost:3000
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
npx @ceotepe/sentinode scan .

# ou en dépendance de dev
npm install -D @ceotepe/sentinode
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
      - run: npx @ceotepe/sentinode scan . --fail-on high
```

Tu préfères GitHub code scanning ? Produis du SARIF et téléverse-le :

```yaml
      - run: npx @ceotepe/sentinode scan . --sarif > sentinode.sarif
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: sentinode.sarif }
```

## API programmatique

```ts
import { scan, probe, formatConsole, exitCodeFor } from "@ceotepe/sentinode";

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
