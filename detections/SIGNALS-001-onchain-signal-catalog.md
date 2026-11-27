# SIGNALS-001: Onchain Detection Signal Catalog (Draft)

**Purpose:** turn findings from my two onchain cases into documented, testable detection signals that could improve wallet warnings and protection controls.

**Status:** every signal below is a **hypothesis**. Thresholds are placeholders, and none has been tested against real data. My evidence is two cases (CASE-000, a benign approval, and CASE-001, a $1M drain), which is enough to motivate signals but not to validate them.

## Summary

| ID | Signal (hypothesis) | When it can fire | Seen in my cases | Suggested action |
|---|---|---|---|---|
| S1 | Unlimited approval to a contract younger than 7 days | Before signing | CASE-001 | Strong warning |
| S2 | Spender source code not verified | Before signing | CASE-001 | Add to risk score |
| S3 | Spender with very little usage | Before signing | CASE-001 | Modifier only, never alone (**weakest signal**) |
| S4 | Spender or recipient on a third-party scam list | Before signing | CASE-001 (timing of label unknown) | Block or strong warning |
| S5 | Third party pulls most of the balance right after an approval | After approval | CASE-001 | Urgent alert, advise revoking |
| S6 | Many unrelated wallets approve the same new spender | Before or after | Not examined | Raise spender risk |
| S7 | Permit signature naming an unlisted spender | Before signing | Not observed | Warning |
| S8 | New EIP-7702 delegation to unrecognized code | Before signing | Not harmful in my cases | Warning |
| S9 | Fresh wallet receives funds and swaps to ETH within minutes | After theft | CASE-001 | Label and monitor |
| S10 | Dust from a look-alike address | Before the user sends funds | Inferred on an attacker wallet | Warn on sending |

## Signal details

### S1: Unlimited approval to a young contract
- **Observable:** `approve` amount at or near the maximum value (2²⁵⁶ − 1); spender is a contract created less than 7 days ago (threshold to tune).
- **Why it matters:** drainers deploy fresh contracts and ask for unlimited access to maximize loss.
- **False positives:** new protocols at launch; apps that always request unlimited approvals (common, to save gas fees). The age condition does most of the work.
- **Severity if true:** High. **Status:** hypothesis.

### S2: Spender source code not verified
- **Observable:** verification status on a block explorer.
- **Why it matters:** attackers often do not publish code. (They can verify code too, so this is never proof of safety.)
- **False positives:** many legitimate new contracts are unverified at first; private bots.
- **Use:** only in combination with other signals.

### S3: Spender with very little usage
- **Observable:** transaction count or number of distinct callers (thresholds to tune) at signing time.
- **Why it matters:** a spender nobody else uses has no track record.
- **False positives:** new legitimate contracts; contracts built for a single user or used for something other than a business.
- **Status:** weakest signal in the catalog (see Review notes). Use only as a modifier.
- *Note:* in CASE-001 the spender had 13 transactions when I checked months later; I could not recover its count at signing time.

### S4: Spender or recipient on a scam list
- **Observable:** labels or reports from block explorers and security firms.
- **Why it matters:** highest precision of the list, but it only covers addresses already reported.
- **False positives:** mislabeled addresses; stale labels.
- **Limit:** in CASE-001 I saw the labels months later and could not tell when they were added; they most likely followed the incident reports. Labels cannot replace signals that work on fresh addresses.

### S5: Third party pulls most of the balance right after an approval
- **Observable:** `transferFrom` calls by the spender, sent by a wallet other than the owner, moving 90% or more of the owner's balance within about 10 blocks of an approval to the same spender.
- **Seen:** CASE-001: 12 seconds after the approval, the whole balance.
- **False positives:** legitimate automation (limit-order relayers, keepers, payment pulls, vesting).
- **Action:** alert immediately and advise revoking the owner's other approvals, because the first theft is final but later ones can still be prevented.
- **Severity if true:** Critical.

### S6: Many unrelated wallets approve the same new spender
- **Observable:** count of distinct owners approving one spender within an hour, combined with the spender's age. Needs data across users.
- **Why it matters:** a campaign hitting many victims looks like a spike for one new spender.
- **False positives:** token launches, airdrop claims, popular new apps.

### S7: Permit signature naming an unlisted spender
- **Observable:** a typed-data permit request (permit or Permit2) naming a spender that is not on an allow-list, with an unlimited amount or a distant deadline.
- **Why it matters:** a signature costs no gas and leaves no onchain trace until used.
- **False positives:** Permit2 is used legitimately by large trading sites, so an allow-list is essential.
- **Status:** **not observed** in my cases (USDT has no permit function). Included from the threat catalogue.

### S8: New EIP-7702 delegation to unrecognized code
- **Observable:** an account authorizing delegation to a contract not on a list of known wallet delegators.
- **Why it matters:** a delegation can hand control of an account to attacker code.
- **False positives:** legitimate smart-account features. In CASE-001, one recipient wallet was delegated to a MetaMask contract, which an allow-list would not flag.

### S9: Fresh wallet receives funds and swaps to ETH within minutes
- **Observable:** wallet age under a day (or few transactions), a large stablecoin inflow, then a swap within about 10 minutes.
- **Seen:** CASE-001: the larger wallet sold USDT 3 minutes after the approval.
- **False positives:** traders, OTC desks, users consolidating funds.
- **Action:** label and monitor; not a user-facing warning.

### S10: Dust from a look-alike address
- **Observable:** an incoming near-zero transfer from an address sharing the first and last few characters with an address the wallet recently dealt with.
- **Why it matters:** address poisoning relies on the user copying the wrong address from history.
- **Seen:** on a recipient wallet in CASE-001 (my inference from matching characters; not verified).
- **False positives:** coincidental matches are rare, but vanity addresses exist.

## Combining signals (hypothesis)
- **Strong warning:** S4 fires, or S1 fires.
- **Informational note:** S2 and S3 fire together on a young spender (S3 never triggers a note on its own).
- **Log and monitor:** S9 or S10 fire.

### Check against my two cases (n = 2, illustration only, not validation)

| | CASE-001 (drain) | CASE-000 (benign) |
|---|---|---|
| S1 (unlimited + under 7 days) | Fires | No (limited amount, 17 days old) |
| S2 (unverified) | Fires | No (verified) |
| S3 (low usage) | Likely | No (1,222 transactions) |
| S5 (third-party pull after approval) | Fires | No |

## Base rates and precision (hypothetical example)
Precision (the share of alerts that are real) depends on how rare the bad event is, not only on how good the rule is. The numbers below are **assumptions chosen for illustration**, not measured rates.

Assume 100,000 unlimited approvals, of which 100 (0.1%) are malicious:

| Rule | True alerts | False alerts | Precision |
|---|---|---|---|
| S1 alone: catches 80% of bad, wrongly flags 1.5% of legitimate | 80 | about 1,499 | about **5%** |
| S1 + S2 + S3 together: catches 60% of bad, wrongly flags 0.1% of legitimate | 60 | about 100 | about **38%** |

Requiring more conditions raises precision but lowers the share of attacks caught (80% down to 60% here). The right balance depends on the action: a subtle indicator can tolerate many false alerts, while a blocking prompt cannot.

**The real base rate and false-positive rates must come from the product's own data.** This is the question I would want to work on with product and engineering.

## Review notes (my assessment)

**Weakest signal: S3 (spender with very little usage).**

In my own reasoning: low usage is not itself a sign of harm. A contract may be new, private, or used for something other than a business, so a small number of transactions says little about intent. If it were shown as a warning or added to a risk score, it could get in the way of **first-time users of legitimate new apps**, and frequent false warnings teach users to ignore warnings.

**Realistic false-positive scenario:** a user tries a legitimate new app launched last week. Its contract has about 20 transactions, the rule flags it, and the user abandons the app or learns to ignore the warning.

**Two further weaknesses (my reasoning, untested):**
- Usage can be raised cheaply by an attacker's own transactions.
- A drain contract's first victims always see low usage, because the count only grows as more people are hit.

**How I would rank signals:** by how much more common each one is among malicious cases than among legitimate ones. A signal that is about equally common in both groups adds almost nothing. I cannot measure these frequencies with two cases, so this ranking is a hypothesis to test with real data.

**Recommendation:** keep S3 only as a small modifier that adds weight when stronger signals (S1, S2, S4) are already present; consider replacing it with a signal about usage that looks artificial, such as usage concentrated among a few related wallets.

## Limits
- Two cases only; no real approval dataset.
- Thresholds are placeholders.
- Some signals (S6, S7, S8) were not observed in my cases.
- Several signals need data an analyst-intern cannot see (aggregate approval data, pending-transaction simulation).

## Ideas not yet cataloged
- Round-number outflows over several days from a flagged wallet (seen in CASE-001).
- Approvals that remain active for long periods after a one-time use.
