# CASE-001: USDT Approval-Phishing Drain (about $1M, Ethereum)

| Field | Detail |
|---|---|
| **Type** | Onchain investigation: approval-phishing drain |
| **Network** | Ethereum mainnet |
| **Date (UTC)** | Jul 8, 2026, 17:51 to 17:55 |
| **Victim** | `0x8c9493…0f89` (shortened; a private individual) |
| **Asset lost** | About 999,999 USDT |
| **Spender (attacker contract)** | `0x1178a87DB6dc5C010E39A325AF1F73BEc6470502` |
| **Receiving wallets** | `0xf84c62572eEaFC90C0BCE3Fb6c85bCB573E68d93` (labeled `Fake_Phishing4592853`) and `0xc508a8C01bc3835BE67e0e5554B7D91A1bb70Da1` (labeled `Fake_Phishing7290941`) |
| **Source of the incident** | Public report by Scam Sniffer (July 2026); all details below were checked on a block explorer |
| **Severity** | High (loss about $1M) |
| **Verdict** | **True positive, malicious: approval phishing followed by an automated drain and rapid cash-out** |

## Summary
The victim signed an **unlimited USDT approval** to a contract created under two hours earlier. Twelve seconds later, a different wallet used that permission to move the victim's USDT to two attacker wallets. About three minutes after the approval, the larger share was sold for ETH through a public trading system.

## Timeline (UTC, Jul 8, 2026)

| Time | Event | Evidence |
|---|---|---|
| 16:06:35 | Spender contract created (unverified source) by `0x687532fd…68E8` | Contract page |
| 17:51:47 | Victim approves the spender for **unlimited** USDT (`ffff…ffff`) | `0x295549f3dabb8c02ed1910386bee51b6bcc6f2074887dba43d54806320b4bde2` |
| 17:51:59 (block 25489460) | `multicall` of `transferFrom`: **200,000 USDT** to `0xf84c…8d93` (sent by a third wallet, `0x6D8c…32b9`) | `0x19ddd4f515f71da24859992496c9b1424bb26a6a9d02075f76b7eb258270f37c` |
| 17:52:35 (block 25489463) | **639,999.49 USDT** to `0xc508…0Da1` and **159,999.87 USDT** to `0xf84c…8d93` | `0x6e882fd802e96c51521869e9f433fec00aac5403d39356820d14e8a3f2e6ffb9` |
| 17:53:47 (block 25489469) | **0.00002 USDT** (dust) to `0xf84c…8d93` | `0x9a2eed106278b2e3b407d1d3ea94cdd4070215796c243e37bb2f10ff86d5410f` |
| 17:54:35 (block 25489473) | `0xf84c…8d93` forwards **159,999 USDT** to `0xc508…0Da1` (consolidation) | `0x003e6fa56a3f42ee05c641431cba43012329297124047760d21aa6c81403fbaa` |
| 17:54:47 (block 25489474) | `0xc508…0Da1` calls `Approve` on USDT | `0x729fcf50a00993bba9f0f219c7f6c23e6e28033c5178015f235e860ac5189f84` |
| 17:54:59 (block 25489475) | **UniswapX swap:** 639,999.495132 USDT sold for about 369.14 ETH | `0x080069691d2dc9ae76db4fe2b3e6aaf9556fa2880bbcf3b5449c2735e3387543` |
| 17:55:35 (block 25489478) | Second UniswapX payout, 92.34 ETH, to `0xc508…0Da1` (seen on the wallet page; transaction not opened) | `0xae661b8011a77c7c31a351ca1ee0f384218a43100e40d676f1c92d6a6057b9cf` |
| Aug 8 to Aug 30 | Five outgoing transfers of 100 to 112 ETH (about 522 ETH in total) from `0xc508…0Da1` to new addresses | Wallet page (list not fully verified) |

Blocks arrive every 12 seconds (confirmed from block numbers), so the first theft came **one block after** the approval.

## Analysis

**1. Mechanism.** USDT has no signature-based `permit` function (its public function list shows none), so this was an ordinary on-chain `approve`. The attacker's contract then called `transferFrom` against the victim's balance. The input data shows two `transferFrom` calls (200,000 and 800,000 USDT), a 20% and 80% request totalling 1,000,000 USDT, which was slightly more than the victim held. The second call therefore could not complete, and the attacker's script then took the exact remainder in the next transaction, again split 80/20.

**2. Automation.** The first theft landed 12 seconds after the approval, and all main transfers finished within 48 seconds. The transactions were sent by a wallet that was neither the contract's creator nor a recipient, which suggests separate roles.

**3. The spender, compared with CASE-000 (routine approval).**

| | This spender | Routine spender (CASE-000) |
|---|---|---|
| Amount approved | **Unlimited** | Exact and limited |
| Age at approval | **1 h 45 min** | About 17 days |
| Source code | **Not verified** | Verified |
| Total transactions | 13 (today) | 1,222 |
| What followed | Outside wallet drained the full balance in 12 s | Normal use, leftovers returned |
| Label | Red warning (seen months later; timing unknown) | None |

**4. Cash-out.** In the swap transaction, the larger wallet sold USDT to a UniswapX solver and received about 369.14 ETH. The amount sold matches, to the cent, what that wallet received from the victim. UniswapX is a legitimate public trading system, so the swap itself is not suspicious; the context is. Time from approval to the first swap was **3 minutes 12 seconds**.

**5. Wallet context.**
- `0xc508…0Da1` first became active on Jul 8, about two hours before the theft, and received ETH from other sources that afternoon, so it was probably used for more than this one incident. It is also delegated to a MetaMask smart-account contract (EIP-7702).
- `0xf84c…8d93` was funded by another wallet that carries a phishing label.
- Both receiving wallets carry labels from third-party reports (Match Systems and MetaMask). I checked the labels months later and could not tell when they were added; they most likely followed the incident reports.

## Signals a product could have used

**Before the user signs (the only point where a warning can prevent the loss):**

| Signal | Visible at signing? | Fired here |
|---|---|---|
| Unlimited approval amount | Yes | Yes |
| Spender contract younger than a day | Yes | Yes (1 h 45 min) |
| Spender source code unverified | Yes | Yes |
| Spender has almost no history | Yes | Yes |
| Spender flagged by a third-party scam list | Only if already reported | Unknown (label seen months later; timing unverified) |

Each is weak on its own (CASE-000 shows an approval to a young contract can be benign), but the combination separates the two cases. This is a hypothesis, not a tested rule.

**After the approval (for monitoring and labeling):**
- A third party transfers the owner's whole token balance within a block or two of an approval.
- The destination wallets are new, consolidate funds, and swap to ETH within minutes.
- Later outflows leave in large round-number chunks.

## User-facing guidance (example)
> This request lets an unfamiliar contract spend **all** of your USDT at any time. The contract was created less than an hour ago and its code is not public. If you did not expect this, reject it and do not connect your wallet to this site.

## Recommended actions
- Flag the spender and both receiving wallets in the product's risk lists.
- For approval prompts, show the contract's age, whether its code is verified, and whether the amount is unlimited.
- Encourage users to review and revoke old approvals.

## Limits
- I do not know how the victim was lured; the onchain record does not show the website or message.
- About 200,000 USDT that stayed in the first receiving wallet was **not traced**.
- The second UniswapX payout and the August outflows were read from the wallet page, not from each transaction.
- The explanation for the 0.00002 USDT dust (rounding by the attacker's script) is a hypothesis.
- I cannot tell whether one person controls all the wallets involved.
- Etherscan's dollar values use today's prices and were ignored.
- Labels are third-party reports.

## Lessons learned
1. A drain is not one event: approval, theft, consolidation, cash-out, and later movement each leave separate evidence.
2. The record is public and permanent, but **the warning has to come before the signature**.
3. The same approval can be benign or malicious; the difference is the spender and the context.
4. Read the whole chain yourself: reports gave the headline, the explorer gave the timeline.
5. State what is not traced instead of filling the gap.
