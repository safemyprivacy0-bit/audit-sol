/**
 * Vulnerability patterns for Solidity smart contract auditing.
 * Each pattern: regex + severity + description + recommendation.
 */

export const VULNERABILITY_PATTERNS = [
  // === CRITICAL ===
  {
    id: "REENTRANCY-01",
    severity: "CRITICAL",
    name: "Reentrancy: state change after external call",
    pattern: /\.call\{[^}]*\}\([^)]*\)[^;]*;[^}]*\b\w+\s*[=+-]/,
    description: "State variable modified after an external call. Classic reentrancy vector.",
    recommendation: "Apply checks-effects-interactions pattern. Move state changes before external calls, or use ReentrancyGuard."
  },
  {
    id: "REENTRANCY-02",
    severity: "CRITICAL",
    name: "Reentrancy: transfer/send before state update",
    pattern: /\.(transfer|send)\([^)]*\)[^;]*;[\s\S]{0,200}(balances|balance|_balance|amounts)\[/,
    description: "ETH transfer before balance update. Potential reentrancy.",
    recommendation: "Update balances before transfers."
  },
  {
    id: "DELEGATECALL-01",
    severity: "CRITICAL",
    name: "Delegatecall to user-controlled address",
    pattern: /delegatecall\([^)]*\)/,
    description: "delegatecall detected. If target is user-controlled, attacker can hijack contract storage.",
    recommendation: "Never delegatecall to untrusted addresses. Use a whitelist of allowed targets."
  },
  {
    id: "SELFDESTRUCT-01",
    severity: "CRITICAL",
    name: "selfdestruct usage",
    pattern: /selfdestruct\(|SELFDESTRUCT/,
    description: "selfdestruct can destroy contract and force-send ETH, breaking invariants.",
    recommendation: "Remove selfdestruct unless absolutely necessary. Consider implications post-Dencun."
  },
  {
    id: "ARBITRARY-CALL-01",
    severity: "CRITICAL",
    name: "Arbitrary low-level call with user input",
    pattern: /\.call\{[^}]*\}\(\s*(abi\.encode|_data|data|payload|_payload|calldata)/,
    description: "Low-level call with potentially user-controlled data. Can execute arbitrary functions.",
    recommendation: "Validate call target and data. Use specific function calls instead of raw .call."
  },

  // === HIGH ===
  {
    id: "ACCESS-01",
    severity: "HIGH",
    name: "Missing access control on sensitive function",
    pattern: /function\s+(withdraw|transfer|mint|burn|pause|unpause|upgrade|set(?:Admin|Owner|Fee|Rate))\s*\([^)]*\)\s+(?:external|public)\s*(?!.*(?:onlyOwner|onlyRole|onlyAdmin|require\s*\(\s*msg\.sender|_checkRole|hasRole))/,
    description: "Sensitive function without apparent access control modifier.",
    recommendation: "Add access control: onlyOwner, onlyRole, or explicit msg.sender check."
  },
  {
    id: "ORACLE-01",
    severity: "HIGH",
    name: "Chainlink stale price check missing",
    pattern: /latestRoundData\(\)/,
    description: "Chainlink oracle call detected. Check for stale price validation (updatedAt, answeredInRound).",
    recommendation: "Validate: require(updatedAt > block.timestamp - MAX_DELAY) and answeredInRound >= roundId."
  },
  {
    id: "FLASH-01",
    severity: "HIGH",
    name: "Token balance used for access control",
    pattern: /balanceOf\(msg\.sender\)\s*(>|>=)\s*\d/,
    description: "Using token balance for authorization. Vulnerable to flash loans.",
    recommendation: "Use voting snapshots or time-weighted balances instead of spot balances."
  },
  {
    id: "UNCHECKED-CALL-01",
    severity: "HIGH",
    name: "Unchecked low-level call return value",
    pattern: /\.call\{[^}]*\}\([^)]*\)\s*;/,
    description: "Return value of .call() not checked. Silent failure possible.",
    recommendation: "Always check: (bool success, ) = addr.call{...}(...); require(success);"
  },
  {
    id: "TX-ORIGIN-01",
    severity: "HIGH",
    name: "tx.origin used for authentication",
    pattern: /tx\.origin/,
    description: "tx.origin used — vulnerable to phishing attacks via malicious contracts.",
    recommendation: "Use msg.sender instead of tx.origin for authentication."
  },

  // === MEDIUM ===
  {
    id: "FRONTRUN-01",
    severity: "MEDIUM",
    name: "Missing slippage protection",
    pattern: /swap\([^)]*\)\s*(?!.*(?:minAmount|amountOutMin|deadline|slippage))/,
    description: "Swap without apparent slippage protection. Vulnerable to sandwich attacks.",
    recommendation: "Add minAmountOut parameter and deadline. Use slippage tolerance."
  },
  {
    id: "CENTRALIZATION-01",
    severity: "MEDIUM",
    name: "Single admin can drain/pause",
    pattern: /onlyOwner[^{]*\{[^}]*(transfer|withdraw|pause)/,
    description: "Single owner can withdraw funds or pause contract. Centralization risk.",
    recommendation: "Consider multisig, timelock, or DAO governance for sensitive operations."
  },
  {
    id: "PRECISION-01",
    severity: "MEDIUM",
    name: "Division before multiplication",
    pattern: /\/ \d+[^;]*\*/,
    description: "Division before multiplication causes precision loss in Solidity integer math.",
    recommendation: "Always multiply before dividing: (a * b) / c instead of (a / c) * b."
  },
  {
    id: "TIMESTAMP-01",
    severity: "MEDIUM",
    name: "Block timestamp dependency",
    pattern: /block\.timestamp\s*(==|<|>|<=|>=)\s*\d/,
    description: "Exact block.timestamp comparison. Miners can manipulate by ~15 seconds.",
    recommendation: "Use block.timestamp only for longer timeframes. Never for equality checks."
  },
  {
    id: "APPROVAL-01",
    severity: "MEDIUM",
    name: "ERC20 approval race condition",
    pattern: /function approve\(/,
    description: "Standard approve() has known race condition between approve calls.",
    recommendation: "Use increaseAllowance/decreaseAllowance or permit (EIP-2612)."
  },

  // === LOW ===
  {
    id: "GAS-01",
    severity: "LOW",
    name: "Unbounded loop over array",
    pattern: /for\s*\([^)]*;\s*\w+\s*<\s*\w+\.length\s*;/,
    description: "Loop iterating over dynamic array. May hit gas limit with large arrays.",
    recommendation: "Use pagination or set maximum iteration bounds."
  },
  {
    id: "FLOATING-01",
    severity: "LOW",
    name: "Floating pragma",
    pattern: /pragma solidity \^/,
    description: "Floating pragma (^) allows compilation with different compiler versions.",
    recommendation: "Lock pragma to specific version: pragma solidity 0.8.x;"
  },
  {
    id: "SHADOW-01",
    severity: "LOW",
    name: "Variable shadowing",
    pattern: /function\s+\w+\([^)]*\b(owner|balance|name|symbol|decimals)\b/,
    description: "Function parameter shadows a common state variable name.",
    recommendation: "Rename parameter to avoid shadowing (e.g., _owner, newOwner)."
  }
];

/**
 * Scan Solidity source code against all patterns.
 * Returns array of findings with line numbers.
 */
export function scanSource(source, filename = "unknown.sol") {
  const lines = source.split("\n");
  const findings = [];

  for (const pattern of VULNERABILITY_PATTERNS) {
    for (let i = 0; i < lines.length; i++) {
      // Check single line
      if (pattern.pattern.test(lines[i])) {
        findings.push({
          ...pattern,
          file: filename,
          line: i + 1,
          code: lines[i].trim(),
          context: lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 3)).join("\n")
        });
      }
    }

    // Also check multi-line matches on full source
    const fullMatch = source.match(pattern.pattern);
    if (fullMatch) {
      const matchIndex = source.indexOf(fullMatch[0]);
      const lineNum = source.substring(0, matchIndex).split("\n").length;
      const exists = findings.some(f => f.id === pattern.id && Math.abs(f.line - lineNum) < 5);
      if (!exists) {
        findings.push({
          ...pattern,
          file: filename,
          line: lineNum,
          code: fullMatch[0].substring(0, 120),
          context: ""
        });
      }
    }
  }

  return findings;
}
