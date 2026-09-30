# On-Chain Early Warning

**Decoy Smart Contracts for Attacker Detection and Automatic Self-Protection of Live Contracts**

Batch 10 · Cyber Security and Blockchain Technology
IDs 2300032271 / 2300033115 / 2300033039 / 2300080173
Mentor: Dr. Ganga Rama Koteswara Rao (Emp ID 6274)

---

## The one-sentence pitch

We plant decoy contracts that no honest user would ever touch. The moment an
attacker touches one, the real contract protects itself automatically — and we
measure how many blocks of warning that buys.

---

## Run it in the review (3 commands)

```bash
cd sentinel
npm install
npx hardhat test                        # 20 passing
npx hardhat run scripts/demo.js         # the 5-act story
npx hardhat run scripts/benchmark.js    # the gas evaluation
```

No wallet, no test ETH, no MetaMask, no internet, no testnet faucet. Everything
runs on the in-process Hardhat chain, so nothing can fail live.

> **If `npx hardhat compile` cannot download the compiler** (restricted network),
> `solc` is already a dev dependency and `hardhat.config.js` prefers the local
> copy automatically. On a normal laptop this just works either way.

---

## What the two halves do

### The sensor — decoy contracts (`Decoy.sol`, `SentinelRegistry.sol`)

Decoys are built to look like rich, badly protected targets: a `balanceOf` that
advertises 412,905 ETH, a `withdraw()` ordered like the classic reentrancy bug,
an `initialized()` returning false. They hold nothing.

They are deployed **from the same EOA as the real vault** (attackers enumerate
deployer history) and verified on the explorer — but are **never linked from any
frontend, document or published ABI**. That is what makes legitimate traffic to
them zero *by construction*, which is the basis of the low false-positive claim.

Scoring escalates on behaviour, not volume:

| Observation | Weight | Running score | State |
|---|---|---|---|
| first probe | 40 | 40 | **suspect** → degraded mode |
| another function selector | +20 | 60 | suspect |
| an unknown selector (fallback sweep) | +20 | 80 | **hostile** |
| a second decoy | +30 | 130 | hostile → refused |

### The reflex — advisory registry (`AdvisoryRegistry.sol`, `Guarded.sol`)

An on-chain warning board. A "subject" is the **`EXTCODEHASH` of a deployed
dependency**, so an advisory names exact bytecode and cannot be spoofed by a
lookalike deployment. A protected contract inheriting `Guarded` re-checks the
board and quarantines itself automatically — reaction latency is **zero blocks**,
because the check happens inside the attacker's own transaction.

---

## Three design constraints we hit while building this

These are real findings, not write-up filler. Each one was caught by a failing
test, and each one is worth a slide.

### 1. A decoy must not revert

The obvious design is: record the probe, then `revert` so the attacker gets
nothing. **It does not work.** A revert unwinds the entire transaction —
including the `SentinelRegistry` write and the `ProbeDetected` event. The alarm
erases itself.

So a decoy must **succeed while yielding nothing**: it records the probe, emits a
plausible `Withdrawal(attacker, 0)`, and returns. This is also better deception
than an obvious trap revert. Covered by the regression test
*"the probe SURVIVES the transaction"*.

### 2. Any state written on a reverting path is lost

The same trap bit us twice more:

- `Guarded` stored `quarantinedAt` to implement auto-resume. The call that
  discovers the quarantine is the call that reverts, so the timestamp was never
  stored and **the auto-resume branch was unreachable**.
- `ProtectedVault` stored an `unlockAt` deadline in its `screened` modifier, then
  reverted with `TimelockActive` in the body — unwinding the deadline, so the
  address was throttled forever.

Both are fixed by deriving the decision from state written by a *different,
successful* transaction: `AdvisoryRegistry.flaggedSince()` and
`SentinelRegistry.firstSeenAt()`. **The quarantine and timelock decisions are now
entirely stateless, therefore revert-safe.**

Corollary: emitting a `Quarantined` event from a reverting path is pointless —
logs from a reverted transaction are discarded. The observable signal is the
registry's own `AdvisoryPublished`.

### 3. Fail-safe, not fail-secure

A defence that locks depositors out of their own money is worse than the bug it
guards against. So:

- `notCompromised` gates **value-accepting** paths only, never a user's exit.
- A *suspect* address is **degraded** (1 ETH cap + 1 hour timelock), not blocked.
- `maxPauseSeconds` **auto-resumes** the contract, so a compromised or negligent
  registry cannot freeze it permanently.
- Only allow-listed curators may publish, so the defence cannot be turned into a
  denial-of-service weapon against every consumer at once.

---

## Measured results

### Detection

| Metric | Result |
|---|---|
| Lead time from first probe to the real vault being attacked | **3 blocks** |
| Defensive reaction latency | **0 blocks** (same transaction) |
| Honest-user threat score after 4 transactions | **0** |
| Honest-user transactions completed | **4 / 4** |

### Gas cost of one guarded `deposit()`

| Watched deps | Baseline | Naive scan | Epoch-cached | Cache saves |
|---|---|---|---|---|
| 1 | 27,812 | 45,667 | 41,053 | 4,614 |
| 2 | 27,812 | 51,278 | 41,053 | 10,225 |
| 4 | 27,812 | 62,500 | 41,053 | 21,447 |
| 8 | 27,812 | 84,944 | 41,053 | 43,891 |
| 16 | 27,812 | 129,833 | 41,053 | 88,780 |

The naive scan grows **linearly** with the dependency count. The epoch-cached
scan is **flat at 41,053 gas** — it never touches the watched array in the common
case, only the registry's `epoch` counter. A cache miss (first call after any
registry change) costs a one-off **+10,969 gas**, then amortises away.

> **Methodology note, stated openly:** an earlier version of this benchmark
> measured a *cold* cached call against the naive scan and wrongly concluded the
> cache was slower. A cache miss pays a one-off write it only earns back on
> subsequent hits, so the figures above warm each path first and report
> steady-state cost.

---

## Stated limitation — `eth_call` is invisible

A read-only simulation never becomes a transaction, leaves no on-chain trace, and
**cannot be detected by this or any on-chain mechanism.** Sophisticated attackers
simulate off-chain before sending anything.

What the system does catch: every **state-changing** probe, and every attacker who
actually transacts — which is ultimately all of them, since the exploit itself
must be a transaction. Partial mitigation: design decoys so the apparent loot is
only revealed by a state change.

Say this before the reviewer does.

---

## Files

```
contracts/
  AdvisoryRegistry.sol   on-chain warning board; curator allow-list; epoch counter
  Guarded.sol            base contract: stateless quarantine + epoch cache
  SentinelRegistry.sol   alarm panel: threat scoring, sightings, firstSeenAt
  Decoy.sol              the bait; succeeds while yielding nothing
  ProtectedVault.sol     the real contract; screened + quarantined; fail-safe exit
test/
  sentinel.test.js       20 tests incl. regressions for all three design constraints
scripts/
  demo.js                5-act end-to-end story with measurements
  benchmark.js           gas sweep across 1..16 watched dependencies
```

## Stack

Solidity 0.8.24 (optimizer, 200 runs) · Hardhat 2.22 · ethers v6 · Mocha/Chai ·
local Hardhat network

---

## Novelty position — how to answer "this already exists"

Verified as of September 2026:

- **"Honeypot contracts"** in the literature means the *opposite* — scam contracts
  built to trap ordinary users. Using decoys to *defend* a real protocol has no
  published paper; the closest artefact found was an
  [unimplemented GitHub idea](https://github.com/MosslandOpenDevs/agentic-orchestrator/issues/4703).
- **Circuit breakers** in smart contracts are manual or guardian-triggered.
  Existing oracle research concerns *price* manipulation, not vulnerability
  advisories driving automatic defence.
- **Adjacent work to cite, not compete with:**
  [Grant, Verify, Revoke](https://arxiv.org/html/2603.15721v1) (blockchain
  compliance patterns), [SMACS](https://arxiv.org/pdf/2003.07495) (smart contract
  access control),
  [Blockchain-Based Accountability: An SLR](https://mesopotamian.press/journals/index.php/CyberSecurity/article/view/928),
  [RACEDB, IEEE S&P 2025](https://ieeexplore.ieee.org/document/11023513/)
  (white-box request-race detection).

**Verify this yourself before the review.** Search Google Scholar for
*"decoy smart contract" detection*, *"honeypot" contract defence*, and
*"vulnerability advisory" "circuit breaker" smart contract*. Paywalled venues are
not visible to a web search, and you want to be able to say out loud that you
checked.
