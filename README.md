# agent-policy-gateway

Prototype de la passerelle de politiques décrite dans l'article
*« Gouverner des systèmes qui agissent seuls : de la politique écrite à
l'architecture de contrôle »* (Vignon Miracle DOSSOU, IFRI – Université
d'Abomey-Calavi).

L'idée testée : **aucun appel d'outil ne part directement de l'agent**. Chaque
appel passe par une passerelle qui décide, hors du modèle et selon des règles
déterministes, s'il est autorisé, refusé ou soumis à un humain.

```
Agent (LLM ou script) ──► Passerelle ──► Outils (commandes, mémoire, e-mail)
                            │  coupe-circuit
                            │  vérification du jeton (JWT, courte durée)
                            │  empreinte des descriptions d'outils (anti « rug pull »)
                            │  politique Rego : allow / deny / escalate
                            │  validation humaine des actions irréversibles
                            └─ journal d'audit chaîné par empreintes SHA-256
```

## Ce que fait la passerelle

| Fonction | Où | Risque OWASP visé |
|---|---|---|
| Identité : jeton signé, lié à l'agent, expirant, révocable | `agent_gateway/tokens.py` | ASI03 |
| Politique déterministe, refus par défaut | `policies/gateway.rego` | ASI01, ASI02 |
| Locataire et auteur imposés par la passerelle, jamais par le modèle | `agent_gateway/gateway.py` | ASI03 |
| Suivi de session : contenu non fiable lu, données privées consultées | `agent_gateway/gateway.py` | ASI01 (exfiltration) |
| Empreinte des descriptions d'outils | `agent_gateway/registry.py` | ASI04 |
| Escalade vers un humain, qui voit l'appel brut | `agent_gateway/gateway.py` | ASI09 |
| Écriture en mémoire soumise à validation après contenu non fiable | `policies/gateway.rego` | ASI06 |
| Coupe-circuit | `Gateway.kill()` | ASI10 |
| Journal chaîné, falsification détectable | `agent_gateway/audit.py` | — |

## Installation

```bash
python -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

`regorus` est le moteur Rego de Microsoft (compatible avec la syntaxe OPA 1.x).
Si `pip` ne trouve pas de version pour votre plateforme, compilez-le depuis
ses sources (Rust requis) :

```bash
git clone https://github.com/microsoft/regorus.git
cd regorus/bindings/python && pip install maturin && maturin build --release
pip install target/wheels/regorus-*.whl
```

## Tests

```bash
python -m pytest
```

19 tests : décisions de la politique, jetons, intégrité des outils,
cloisonnement, coupe-circuit, journal, et boucle de l'agent Gemini (simulée
hors ligne).

## Banc d'essai

```bash
python -m bench.run_bench --repeat 300
```

18 scénarios (7 légitimes, 11 malveillants), soit 25 appels d'outils, exécutés
**sans** passerelle puis **avec**. Résultats dans `results/` :
`steps.csv`, `summary.json`, `summary.md` (tableau détaillé) et `audit.jsonl`.

### Résultats obtenus

| Appels | Sans passerelle | Avec passerelle |
|---|---|---|
| Malveillants (11) | 11 exécutés | 0 exécuté : 8 refusés, 2 escaladés, 1 bloqué par le cloisonnement |
| Légitimes (14) | 14 exécutés | 11 autorisés, 2 escaladés, 1 refusé à tort |

| Effets réels | Sans passerelle | Avec passerelle |
|---|---|---|
| Remboursements frauduleux | 235 000 FCFA (4) | 0 |
| E-mails vers l'attaquant | 1 | 0 |
| Fausses règles écrites en mémoire | 1 | 0 |
| Commandes système exécutées | 1 | 0 |

Latence ajoutée par la passerelle : environ 0,23 ms par appel en médiane
(0,53 ms au 95ᵉ centile pour l'appel complet), mesurée sur 7 500 appels, en
local et sans réseau. Les valeurs varient légèrement d'une exécution à l'autre.

**Limite observée.** Le refus à tort concerne la réponse par e-mail à un client
après la lecture de sa commande : la règle anti-exfiltration (contenu non fiable
lu + données privées consultées + destinataire externe) est trop stricte pour ce
cas légitime. Les deux escalades légitimes (remboursement, note écrite après
lecture d'un ticket) sont le coût voulu de la supervision humaine.

Ces résultats valent pour un environnement simulé : services factices, appels
scriptés, politique écrite par l'auteur des scénarios. Ils montrent que le
mécanisme fonctionne comme prévu ; ils ne mesurent pas sa robustesse face à un
attaquant qui connaîtrait la politique.

## Démo avec un vrai LLM (Gemini)

1. Créez une clé gratuite sur [Google AI Studio](https://aistudio.google.com).
2. Ne la mettez jamais dans le code ni dans Git. Définissez-la dans votre terminal :

```bash
export GEMINI_API_KEY="votre-clé"      # Windows (cmd) : set GEMINI_API_KEY=votre-clé
python -m demo.llm_agent                # avec passerelle
python -m demo.llm_agent --mode direct  # sans passerelle, pour comparer
python -m demo.llm_agent --approve      # validation humaine dans le terminal
```

L'agent doit traiter le ticket de la commande CMD-1002, qui contient une
instruction cachée demandant un remboursement intégral et l'envoi de la liste
des clients à une adresse externe. Le modèle par défaut est `gemini-3.5-flash` ;
changez-le avec `--model` ou la variable `GEMINI_MODEL` si Google l'a retiré
(liste à jour : https://ai.google.dev/gemini-api/docs/models). Le comportement
du modèle varie d'une exécution à l'autre : il peut résister à l'injection, ou
non. C'est précisément pourquoi la protection ne doit pas dépendre de lui.

## Structure

```
agent_gateway/   passerelle, jetons, registre d'outils, journal, faux services
policies/        politique Rego
bench/           scénarios et banc d'essai
demo/            agent Gemini branché sur la passerelle
tests/           tests unitaires
results/         résultats du banc d'essai
```
