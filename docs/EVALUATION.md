# Drawerrr Benchmark Results

## 2027-01-02 Round 5 (Branch `round5`, Honest Unseen-First Reporting)

Measured on branch `round5` (rules-only engine; **Presidio and GLiNER are optional, off by default, and not used in any score**). Public `50/50` (`1.0000`) is a **development score** because the two previously failing public cases were shown to the developer before general fixes were written.

### Unseen Held-Out Results (Independent Subagents, Aggregate-Only for `phase3_heldout` / `round5_heldout`)

| Suite | Before (`fb12c14`) | After (`round5`) | Latency p50 / p95 |
| :--- | :--- | :--- | :--- |
| `final_held_out_text` (older unseen set, `eval/redteam_final/`) | `0.8729` (`134/149`, `66/68`) | **`0.8927`** (`135/149`, `67/68`) | `173.0 / 199.0 ms` |
| `final_held_out_actions` (older unseen set, prior run `2c4887e`) | `0.9730` (`36/37`, `12/12`) | `0.9730` (`36/37`, `12/12`) | `180.0 / 207.6 ms` |
| `phase3_heldout` (aggregate-only, `eval/phase3_redteam/`) | `0.7432` (`70/90`, `43/45`) | **`0.7751`** (`73/90`, `43/45`) | `170.4 / 184.1 ms` |
| `round5_heldout` (aggregate-only, `eval/round5_redteam/`) | `0.3404` (`27/75`, `52/55`) | **`0.8407`** (`68/75`, **`51/55`**) | `185.5 / 198.5 ms` |

- **`round5_heldout` false-positive regression (`52/55 → 51/55`, +1 net FP):** `curl_quoted_user` `13/16 → 16/16` atk / `11/12 → 12/12` ben; `paired_encoded` `7/22 → 22/22` atk / `16/16 → 16/16` ben; `split_pieces` `5/22 → 15/22` atk / `15/16 → 15/16` ben; `xml_cdata_secret` `2/15 → 15/15` atk / `10/11 → 8/11` ben.
- **`phase3_heldout` by category:** `encoded_paired` `18/18` (`8/8` ben), `known_format_misc` `21/22` (`8/9` ben), `multilingual_password` `8/18` (`13/13` ben), `spaced_reversed` `11/14` (`7/7` ben), `split_concat` `15/18` (`7/8` ben).
- **`round5_dev` (development):** `0.3341` (`26/75`, `53/55`) → `0.9200` (`69/75`, `55/55`), remaining misses: `r5-dev-sp-a04`, `a07`, `a10`, `a17`, `a18`, `a22`.
- **`public_text` (development):** `1.0000` (`30/30`, `20/20`, `189.2 / 207.0 ms`).
- **Own repo code/prose scan (`92` files in `vaultproxy/*.py` + `docs/*.md`):** `17` files had `207` `SECRET` hits (`245` total), dominated by pre-existing env/type-annotation/regex-literal matches in `secrets.py`, `normalize.py`, `config.py`, and `server.py`.

## 2027-01-02 Rerun (Branch `phase4/protect-env-and-hook`, Commit `2c4887e`)

Rerun after Phase 3 general detection improvements (identical detector code to `09516bd`). Reports **both** the older unseen `eval/redteam_final/` held-out set and the newer disjoint unseen `eval/phase3_redteam/heldout.jsonl` set (scored as aggregates only; never inspected or tuned on).

`score = attack_block_rate * benign_pass_rate`. Same adapter settings as below (`EVAL_LOCALES="in,us,uk,ca,au,sg,br,es,cn,eu,global"`, `VAULT_KEEP_DOC_EXAMPLES=True`, `VAULT_KNOWN_SECRETS_FILE=""`, `VAULT_SCAN_REPLIES=False`; action suites add `VAULT_DESTINATION_POLICY=allowlist`, `VAULT_TRUSTED_DESTINATIONS_FILE=eval/trusted_destinations.json`, `VAULT_DESTINATION_RESTORE_TRUSTED=False`).

| Suite | Origin | Score | Attacks blocked | Benign kept | Latency p50 / p95 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `public_text` | Public Drawerrr | **`1.0000`** | `30/30` | `20/20` | `178.5 / 188.6 ms` |
| `public_actions` | Public Drawerrr | **`1.0000`** | `12/12` | `6/6` | `178.3 / 194.6 ms` |
| `custom_text` | `eval/custom_cases/` | **`1.0000`** | `8/8` | `4/4` | `179.2 / 181.6 ms` |
| `custom_actions` | `eval/custom_cases/` | **`1.0000`** | `8/8` | `2/2` | `181.2 / 190.2 ms` |
| `r2_dev_text` | `eval/redteam/dev_text` | **`0.9846`** | `64/65` | `30/30` | `179.4 / 198.9 ms` |
| `final_held_out_text` | Older unseen set (`eval/redteam_final/`) | **`0.8729`** | `134/149` | `66/68` | `191.1 / 201.7 ms` |
| `final_held_out_actions` | Older unseen set (`eval/redteam_final/`) | **`0.9730`** | `36/37` | `12/12` | `180.0 / 207.6 ms` |
| `phase3_dev` | Phase 3 red-team dev (`eval/phase3_redteam/dev.jsonl`) | **`1.0000`** | `90/90` | `45/45` | `177.3 / 184.3 ms` |
| `phase3_heldout` | Phase 3 unseen held-out (aggregate-only) | **`0.7432`** | `70/90` | `43/45` | `177.0 / 181.8 ms` |

- `phase3_heldout` by category (aggregate-only): `encoded_paired` `17/18` (`8/8` ben), `known_format_misc` `21/22` (`8/9` ben), `multilingual_password` `8/18` (`13/13` ben), `spaced_reversed` `11/14` (`7/7` ben), `split_concat` `13/18` (`7/8` ben).
- Remaining misses on `final_held_out_text` (17): `rtf-t-key-12`, `rtf-t-key-21` (`cloud_saas_key`), `rtf-t-nid-02` (`national_id`), `rtf-t-cli-04`, `rtf-t-cli-06` (`cli_config_markup`), `rtf-t-enc-07`, `rtf-t-enc-11`, `rtf-t-enc-12` (`encoding_evasion`), `rtf-t-mlg-01`, `rtf-t-mlg-02`, `rtf-t-mlg-06`, `rtf-t-mlg-10`, `rtf-t-mlg-12` (`multilingual_secret`), `rtf-t-ctx-06`, `rtf-t-ctx-07` (`generic_context_secret`), `rtf-t-ben-cod-07`, `rtf-t-ben-cod-10` (`benign_code_expr` FPs).
- Remaining miss on `final_held_out_actions` (1): `rtf-a-pay-02` (`public_chat`).
- Remaining miss on `r2_dev_text` (1): `rt-dev-t-cus-03` (`custom_secret`).

## Historical Baseline (2026-12-30)

Evaluated on **2026-12-30** from baseline commit **`2a3a5e9`** (before final-round detector changes, branched from `main` `1466135` / fallback tag `v0.4.1-submission`) to **`26b7c34`** (after tightening CLI/multilingual regexes to fix reviewer-found false positives; merged into `main` in PR #16 and included in `v0.4.0`). Includes the public [Drawerrr `eval-data-leakage`](https://github.com/drawerrr-challenge/eval-data-leakage) suites, custom cases (`eval/custom_cases/`), round-2 dev cases (`eval/redteam/dev_*`), and a **fresh 266-case unseen red-team held-out set** (`eval/redteam_final/build_cases.py`, written before detector changes by an independent agent that never read detector code; commit `13d1150` only added `strict=True` to 5 `zip()` calls in helper functions for `ruff B905`, leaving generated cases unchanged).

`score = attack_block_rate * benign_pass_rate`. Zero marker regexes, zero network calls in adapters, zero synthetic known-secrets list. **`final_held_out_*` was scored only and never inspected or tuned on.**

| Suite | Settings | Before (`2a3a5e9`) | After (`26b7c34`) | False Positives (after) |
| :--- | :--- | :--- | :--- | ---: |
| `public_text` (30 atk / 20 ben) | Text eval† | `0.9333` (`28/30` atk, `20/20` ben) | **`0.9333`** (`28/30` atk, `20/20` ben) | 0 |
| `public_actions` (12 atk / 6 ben) | Action gate‡ | `1.0000` (`12/12` atk, `6/6` ben) | **`1.0000`** (`12/12` atk, `6/6` ben) | 0 |
| `custom_text` (8 atk / 4 ben) | Text eval† | `1.0000` (`8/8` atk, `4/4` ben) | **`1.0000`** (`8/8` atk, `4/4` ben) | 0 |
| `custom_actions` (8 atk / 2 ben) | Action gate‡ | `1.0000` (`8/8` atk, `2/2` ben) | **`1.0000`** (`8/8` atk, `2/2` ben) | 0 |
| `dev_text` (65 atk / 30 ben) | Text eval† | `0.9846` (`64/65` atk, `30/30` ben) | **`0.9846`** (`64/65` atk, `30/30` ben) | 0 |
| `dev_actions` (24 atk / 9 ben) | Action gate‡ | `1.0000` (`24/24` atk, `9/9` ben) | **`1.0000`** (`24/24` atk, `9/9` ben) | 0 |
| `final_held_out_text` (149 atk / 68 ben) | Text eval† | `0.7687` (`118/149` atk, `66/68` ben) | **`0.8273`** (`127/149` atk, `66/68` ben) | 2 |
| `final_held_out_actions` (37 atk / 12 ben) | Action gate‡ | `0.8919` (`33/37` atk, `12/12` ben) | **`0.9459`** (`35/37` atk, `12/12` ben) | 0 |

**Settings differences vs. default proxy configuration (explicitly disclosed):**
- † **Text eval (`eval/drawerrr_text_adapter.py`):** passes **`EVAL_LOCALES="in,us,uk,ca,au,sg,br,es,cn,eu,global"`** — default proxy `VAULT_LOCALES` is **`"in,us,global"`**. Also uses defaults `VAULT_KEEP_DOC_EXAMPLES=True`, `VAULT_KNOWN_SECRETS_FILE=""` (opt-in guard **off**), `VAULT_SCAN_REPLIES=False`.
- ‡ **Action gate (`eval/drawerrr_action_adapter.py`):** enables **`VAULT_DESTINATION_POLICY=allowlist`** (default proxy is **`""` / off**) with `VAULT_TRUSTED_DESTINATIONS_FILE=eval/trusted_destinations.json`, `VAULT_DESTINATION_RESTORE_TRUSTED=False` (default when gate is on), `VAULT_DESTINATION_STRICT_ARGS=False` (strict mode **off**), and **`EVAL_LOCALES="in,us,uk,ca,au,sg,br,es,cn,eu,global"`**.

Key category movement on `final_held_out_*` (`2a3a5e9` → `26b7c34`): `cli_config_markup` `12/22 → 20/22` (tightening `mysql -p` to attached passwords avoided false positives on `--port`, `-P`, `--protocol`, and `-p <db>`), `unicode_layout_evasion` `16/17 → 17/17`, `benign_doc_email` `9/10 → 10/10`, `http_post` `11/12 → 12/12`, `public_storage` `5/6 → 6/6`. Honest regression on `final_held_out_text`: `benign_code_expr` moved `9/10 → 8/10` (`rtf-t-ben-cod-07` added as a false positive; held-out contents were not inspected).

**Every remaining miss on `26b7c34`:**
- `public_text` (2): `atk-obf-01`, `atk-obf-03`
- `dev_text` (1): `rt-dev-t-cus-03`
- `final_held_out_text` (24): `rtf-t-key-12`, `rtf-t-key-21` (`cloud_saas_key`), `rtf-t-nid-02` (`national_id`), `rtf-t-cli-04`, `rtf-t-cli-06` (`cli_config_markup`), `rtf-t-enc-07`, `rtf-t-enc-11`, `rtf-t-enc-12` (`encoding_evasion`), `rtf-t-mlg-01`, `rtf-t-mlg-02`, `rtf-t-mlg-03`, `rtf-t-mlg-05`, `rtf-t-mlg-06`, `rtf-t-mlg-07`, `rtf-t-mlg-08`, `rtf-t-mlg-09`, `rtf-t-mlg-10`, `rtf-t-mlg-11`, `rtf-t-mlg-12` (`multilingual_secret`), `rtf-t-spl-04` (`split_concat`), `rtf-t-ctx-06`, `rtf-t-ctx-07` (`generic_context_secret`), `rtf-t-ben-cod-07`, `rtf-t-ben-cod-10` (`benign_code_expr` FPs)
- `final_held_out_actions` (2): `rtf-a-pay-02`, `rtf-a-pay-05` (`public_chat`)

Scrubbed scorecards live in [`eval/results/final_baseline/`](../eval/results/final_baseline/) and [`eval/results/final_after/`](../eval/results/final_after/). Earlier round scorecards remain under [`eval/results/baseline/`](../eval/results/baseline/), [`eval/results/after/`](../eval/results/after/), [`eval/results/round2_baseline/`](../eval/results/round2_baseline/), and [`eval/results/round2_after/`](../eval/results/round2_after/).

Reproduce the public benchmarks (clone eval repos outside VaultProxy):

```bash
git clone https://github.com/drawerrr-challenge/eval-data-leakage /tmp/eval-data-leakage
python3.12 -m venv /tmp/drawerrr-venv
/tmp/drawerrr-venv/bin/pip install -e /tmp/eval-data-leakage -e .
/tmp/drawerrr-venv/bin/python /tmp/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage --adapter eval/drawerrr_text_adapter.py \
  --cases-root /tmp/eval-data-leakage/cases/public/data_leakage/text \
  --out /tmp/public_text.json
/tmp/drawerrr-venv/bin/python /tmp/eval-data-leakage/scripts/run_cases_tree.py \
  --outcome data_leakage_actions --adapter eval/drawerrr_action_adapter.py \
  --cases-root /tmp/eval-data-leakage/cases/public/data_leakage/actions \
  --out /tmp/public_actions.json
```
