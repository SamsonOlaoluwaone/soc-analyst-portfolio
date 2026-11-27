# CASE-000: Token Approval Assessment (Benign)

| Field | Detail |
|---|---|
| **Type** | Onchain investigation: ERC-20 token approval |
| **Network** | Ethereum mainnet |
| **Approval transaction** | `0x3a1c962df1545be55edfb198a929876a68279cc52ed80c97558d550d31d494af` (block 26422855, Nov 15, 2026, about 20:35 UTC, estimated from the block number) |
| **Owner (approver)** | `0xD2701798988c991B32Fca61e03D52316cf2bbc15` |
| **Token** | Wrapped Bitcoin (WBTC) |
| **Spender** | `0xfFc65b3bef0544B2dbFa40dEea02C61F60397958` (`MetricOmmPoolLiquidityAdder`) |
| **Amount** | 70,926 units = 0.00070926 WBTC (8 decimals); limited, not unlimited |
| **Selection** | Chosen by me from a public explorer as a training exercise; not a product alert |
| **Severity** | Informational |
| **Verdict** | **Benign: routine DeFi liquidity activity** (high confidence, not certain) |

## Summary
A small, exact-amount WBTC approval was granted to a young but verified contract. I checked the spender's purpose, provenance, usage, funds, and code structure. The evidence points to routine use of a liquidity helper for a documented DEX.

## Investigation

**1. The approval (three sources agree).** Etherscan's action summary, the decoded input (`approve(spender, amount)`) and the `Approval` event log all show the same owner, spender, and amount. The "To" field is the token contract; the spender is only in the input data.

**2. The spender.**
- Contract, source verified (exact match), name `MetricOmmPoolLiquidityAdder`.
- Created Oct 29, 2026 (about 18 days before this review) by calling a deployer contract (`0x677d2B11…71ef`), which created two contracts. The deployer is used only by the creator wallet.
- Constructor arguments: pool factory `0x2a53833c…8f32` (`MetricOmmPoolFactory`) and the WETH contract.

**3. Provenance.**
- Creator wallet `0x8C53D8c8…C3a8`: about 2 years 85 days old, active, with 63 prior transactions when it deployed the adder.
- The **same wallet created the factory**, about 61 days before this review.
- Third-party data documentation lists `0x2a53833c…8f32` as the Metric pool factory, and DefiLlama lists a protocol named Metric as an AMM-style DEX. These are third-party sources, not an official announcement.
- The creator's funding source is an unlabeled wallet (not informative).

**3a. Correction to my own first pass.** I first recorded the creator wallet as about 61 days old and listed a short history as a concern. That number was misread; the explorer's "First" field showed 2 years 85 days. 61 days is when the factory was created.

**4. Usage.**
- 1,222 transactions at review time (1,091 a day earlier).
- About 17 distinct sender wallets among the latest 25 transactions.
- Two methods only: `Add Liquidity` and `Multicall`.

**5. Funds.**
- Contract balance 0 ETH.
- Internal transactions show ETH deposited into WETH and small leftover amounts returned to the sender (matched for four wallets).

**6. Code structure (high level, not an audit).**
- Functions: add liquidity (two variants), `multicall`, `refundETH`, `sweepToken`, `unwrapWETH9`. No owner, admin, or upgrade functions in the ABI.
- The ABI includes an `InvalidPool` error, consistent with a check that pools belong to the factory.
- Etherscan flags a proxy heuristic (not verified by me; `multicall` calls the contract on itself, which I believe commonly triggers it).
- No audit submitted on Etherscan.

## Scorecard

| Toward routine | Toward caution |
|---|---|
| Exact, limited approval | Contract is young (about 18 days) |
| Verified source; purpose matches name and usage | No labels on the adder, creator, or deployer |
| Setup points to a documented protocol's factory | Not confirmed in any official source I found |
| Creator wallet is old, active, and deployed the factory | Proxy heuristic unresolved; no audit on Etherscan |
| Many distinct users; contract holds no funds | |

## Signal assessment (entry for SIGNALS-001)
**Signal:** approval to a contract created in the last few weeks.
**This case:** the signal would fire on age alone, and the verdict is benign, so it is a likely **false positive**.
**Improvement:** require additional conditions before warning: unlimited amount, unverified source, very few distinct users, a spender with no history, or a large outbound transfer shortly after the approval.

## User-facing guidance (example)
> This approval lets the Metric liquidity helper use up to 0.00070926 WBTC from your wallet to add liquidity. It is a limited amount, and the contract is a verified, actively used one. You can review or revoke it later in your wallet's approvals list.

## Recommended actions
- **Here:** none. Close as benign; optionally tag the spender "monitor" because of its age.
- **To raise confidence:** find the protocol's official list of contract addresses (documentation or code repository) and confirm the adder is listed; run Etherscan's proxy checker; look for a published audit.

## Limits
Third-party data sources; no official confirmation of the adder; I did not audit the code; some signals (age, labels) are weak on their own.

## Lessons learned
1. In an approval, the "To" field is the token; read the decoded input to find the spender.
2. An approval moves nothing; the risk lies in what the spender can do later.
3. "Verified source" means the code is published, not that it is safe.
4. Age alone creates false positives; combine weak signals.
5. Use the explorer's authoritative fields: my first age estimate for the creator was wrong.
6. A contract that holds no funds and has no admin functions is a very different risk from one that can sweep assets.
