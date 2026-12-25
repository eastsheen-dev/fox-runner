# Test Case Tagging (`WithTags`) Guide & Standard Taxonomy

## 1. Purpose

Tags classify `fox` test cases across orthogonal dimensions so CI pipelines and developers can:
1. **Gate releases by stage**: separate fast PR/post-deploy `smoke` checks from full nightly `regression` suites.
2. **Target specific business domains**: run only affected modules or end-to-end scenarios (e.g. `shop+order+checkout`).
3. **Protect production (`pro`) inspections**: run strictly `readonly` cases in production while blocking `write` and `destructive` cases.
4. **Isolate external outages & flakiness**: exclude `!third_party`, `!slow`, or `!flaky` cases without blocking core pipelines.

---

## 2. Naming Rules & Constants Package

1. **Lowercase `snake_case` only**: never use uppercase, localized words, or synonyms (use `smoke`, not `smoking`; use `regression`, not `reg`).
2. **Cycle-free Go constants**: import [`github.com/eastsheen-dev/fox-runner/fox/tag`](../fox/tag/tags.go) (`tag.Smoke`, `tag.Regression`, `tag.P0`, `tag.Positive`, `tag.Readonly`, etc.) for compile-time safety; `foxcatalog` folds these constants statically.
3. **Client-end inheritance**: `<biz>/<end>/common.go` (`NewConfig`) can attach the business line and client end (e.g. `"shop", "app"`), so Go cases do not need to repeat them.

---

## 3. Six-Dimension Taxonomy

| Dimension | Standard Tags (`tag.*`) | Requirement | Description |
|---|---|---|---|
| **1. Business Line & End** | `shop`, `billing` / `app`, `admin`, `web` | Auto-inherited *(explicit in YAML)* | Product line and client end. |
| **2. Execution Stage** | `smoke`, `regression` | **Required** | `smoke`: fast, deterministic PR/release gate; `regression`: full functional & boundary suite. |
| **3. Priority** | `p0`, `p1`, `p2` | Recommended | `p0`: critical login/core flows; `p1`: standard features; `p2`: edge validations. |
| **4. Polarity & Security** | `positive`, `negative`, `auth` | **Required** | `positive`: valid inputs; `negative`: boundary/error rejection; `auth`: token/IDOR checks. |
| **5. Side-Effect Safety** | `readonly`, `write`, `destructive` | **Recommended** | `readonly`: safe for `pro` inspection; `write`: mutates test data; `destructive`: high-risk account/config reset. |
| **6. Module & Traits** | Modules: `auth`, `user`, `order`, `payment`<br>Scenarios: `checkout`, `refund`, `profile`<br>Traits: `collection`, `upload`, `validation`, `third_party`, `slow`, `flaky` | **Module required** *(others optional)* | Domain module, sub-scenario, and technical/governance traits. |

---

## 4. Boolean Tag Filter Recipes

`--tag` supports `+` (`AND`), `,` (`OR`), and `!` (`NOT`):

```sh
# Fast PR smoke gate
go run ./cmd/fox run --env sit --tag "shop+app+smoke,!slow,!flaky"

# Nightly full regression excluding destructive cases
go run ./cmd/fox run --env sit --tag "regression,!destructive,!flaky"

# Safe production read-only health check
go run ./cmd/fox run --env pro --confirm-env pro --tag "shop+p0+readonly,!flaky"

# Order checkout scenario verification
go run ./cmd/fox run --env sit --tag "shop+order+checkout"
```
