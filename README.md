# audit-cli

Fast, pattern-based smart contract security scanner for Solidity. Detects reentrancy, access control gaps, oracle issues, unchecked calls, and 15+ vulnerability classes.

## Install

```bash
npx @onebrain/audit-cli <target>
```

Or install globally:

```bash
npm install -g @onebrain/audit-cli
```

## Usage

```bash
# Scan a local file
audit-sol MyContract.sol

# Scan a directory of contracts
audit-sol contracts/ --dir

# Fetch and scan a verified contract from chain
audit-sol 0x1234...abcd --chain ethereum
audit-sol 0x1234...abcd --chain base
audit-sol 0x1234...abcd --chain arbitrum
audit-sol 0x1234...abcd --chain optimism

# Scan from GitHub
audit-sol https://github.com/user/repo/blob/main/src/Contract.sol

# Save report
audit-sol contracts/ --dir > audit-report.md
```

## Supported Chains

| Chain | Explorer |
|-------|----------|
| Ethereum | Etherscan |
| Base | Basescan |
| Arbitrum | Arbiscan |
| Optimism | Optimistic Etherscan |

Set API keys via environment variables:
```bash
export ETHERSCAN_API_KEY=your_key
export BASESCAN_API_KEY=your_key
export ARBISCAN_API_KEY=your_key
export OPTIMISM_API_KEY=your_key
```

## Vulnerability Classes

| ID | Severity | Name |
|----|----------|------|
| REENTRANCY-01 | CRITICAL | State change after external call |
| REENTRANCY-02 | CRITICAL | Transfer before state update |
| DELEGATECALL-01 | CRITICAL | Delegatecall to user-controlled address |
| SELFDESTRUCT-01 | CRITICAL | selfdestruct usage |
| ARBITRARY-CALL-01 | CRITICAL | Arbitrary low-level call with user input |
| ACCESS-01 | HIGH | Missing access control on sensitive function |
| ORACLE-01 | HIGH | Chainlink stale price check missing |
| FLASH-01 | HIGH | Token balance used for access control |
| UNCHECKED-CALL-01 | HIGH | Unchecked low-level call return value |
| TX-ORIGIN-01 | HIGH | tx.origin used for authentication |
| FRONTRUN-01 | MEDIUM | Missing slippage protection |
| CENTRALIZATION-01 | MEDIUM | Single admin can drain/pause |
| PRECISION-01 | MEDIUM | Division before multiplication |
| TIMESTAMP-01 | MEDIUM | Block timestamp dependency |
| APPROVAL-01 | MEDIUM | ERC20 approval race condition |
| GAS-01 | LOW | Unbounded loop over array |
| FLOATING-01 | LOW | Floating pragma |
| SHADOW-01 | LOW | Variable shadowing |

## Output

Generates a Markdown report with:
- Summary table (findings by severity)
- Overall risk score
- Detailed findings with code context and recommendations

## Limitations

This is a static pattern matcher — it catches common vulnerability patterns but:
- May produce false positives
- Cannot detect complex logic bugs
- Does not replace manual expert review or formal verification

For thorough audits, combine with fuzzing (Echidna/Foundry), symbolic execution (Halmos), and manual review.

## License

MIT
