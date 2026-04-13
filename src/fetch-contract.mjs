/**
 * Fetch verified contract source from block explorers.
 * Supports: Etherscan, Basescan, Arbiscan, Optimistic Etherscan.
 */

const EXPLORERS = {
  ethereum: { url: "https://api.etherscan.io/api", key: process.env.ETHERSCAN_API_KEY || "" },
  base:     { url: "https://api.basescan.org/api", key: process.env.BASESCAN_API_KEY || "" },
  arbitrum: { url: "https://api.arbiscan.io/api", key: process.env.ARBISCAN_API_KEY || "" },
  optimism: { url: "https://api-optimistic.etherscan.io/api", key: process.env.OPTIMISM_API_KEY || "" },
};

/**
 * Fetch contract source code from explorer API.
 * @param {string} address - Contract address (0x...)
 * @param {string} chain - ethereum|base|arbitrum|optimism
 * @returns {Promise<{name: string, source: string, compiler: string, abi: string}[]>}
 */
export async function fetchContractSource(address, chain = "ethereum") {
  const explorer = EXPLORERS[chain];
  if (!explorer) throw new Error(`Unknown chain: ${chain}. Supported: ${Object.keys(EXPLORERS).join(", ")}`);

  const params = new URLSearchParams({
    module: "contract",
    action: "getsourcecode",
    address,
    apikey: explorer.key,
  });

  const resp = await fetch(`${explorer.url}?${params}`);
  const data = await resp.json();

  if (data.status !== "1" || !data.result?.[0]?.SourceCode) {
    throw new Error(`Failed to fetch contract ${address} on ${chain}: ${data.message || "not verified"}`);
  }

  const result = data.result[0];
  let sources = [];

  // Handle multi-file contracts (JSON format)
  let sourceCode = result.SourceCode;
  if (sourceCode.startsWith("{{")) {
    sourceCode = sourceCode.slice(1, -1); // Remove extra braces
  }

  try {
    const parsed = JSON.parse(sourceCode);
    const files = parsed.sources || parsed;
    for (const [path, fileData] of Object.entries(files)) {
      sources.push({
        name: path,
        source: fileData.content || fileData,
        compiler: result.CompilerVersion,
      });
    }
  } catch {
    // Single file contract
    sources.push({
      name: result.ContractName + ".sol",
      source: sourceCode,
      compiler: result.CompilerVersion,
    });
  }

  return sources;
}

/**
 * Fetch contract source from GitHub repo (raw file).
 * @param {string} repoUrl - GitHub URL to .sol file
 */
export async function fetchFromGitHub(repoUrl) {
  const rawUrl = repoUrl
    .replace("github.com", "raw.githubusercontent.com")
    .replace("/blob/", "/");

  const resp = await fetch(rawUrl);
  if (!resp.ok) throw new Error(`Failed to fetch ${rawUrl}: ${resp.status}`);

  const source = await resp.text();
  const name = rawUrl.split("/").pop();

  return [{ name, source, compiler: "unknown" }];
}
