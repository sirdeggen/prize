# Prize: BSV Key Recovery Challenge

This repository demonstrates a successful Bitcoin SV (BSV) private key recovery and fund sweep using only **4 of 5 slices** of a WIF-encoded private key.

## The Challenge

A Bitcoin private key in WIF (Wallet Import Format) was split into 5 slices:
- **Slices 1-4**: 44 characters (known)
- **Slice 5**: 8 characters (unknown)

The challenge: Recover the complete 52-character WIF key and sweep any funds at the corresponding address.

## How It Was Possible

### The Key Insight

A compressed mainnet Bitcoin WIF key has 52 Base58-encoded characters. The crucial insight was that **the last 4 bytes encode a checksum**, which means:

1. The actual entropy/secret is in the first 48 characters
2. Given a partial WIF, you can **repair the checksum** for any guess
3. You only need to find the correct **payload bytes**, not the exact checksum

### The Search Space Reduction

With 8 unknown characters, a naive brute force would require:
- 58^8 = **128,063,081,718,016 attempts** (128 trillion)

However, the solution uses a clever optimization:
- **Vary only the first 3 characters** of the 8-character suffix
- **Fix the remaining 5 characters** to '1' (the first Base58 character)
- This reduces the search space to: 58^3 = **195,112 attempts**

### Why This Works

The checksum-repair technique allows testing incorrect suffixes:

1. **Build a candidate**: `knownPrefix + guessedPrefix + "11111"`
2. **Decode Base58**: Get the raw bytes (with wrong checksum)
3. **Drop the checksum**: Remove the last 4 bytes
4. **Recompute checksum**: Hash256 the payload and take first 4 bytes
5. **Re-encode**: Convert back to Base58 WIF
6. **Validate**: Try `PrivateKey.fromWif(repairedWif)`

If the repaired WIF is valid and still starts with the known prefix, it's a candidate key.

## The Implementation

### Key Recovery Algorithm

```typescript
// For each combination of 3 Base58 characters
for (let i = 0; i < 58; i++) {
  for (let j = 0; j < 58; j++) {
    for (let k = 0; k < 58; k++) {
      // Build candidate with fixed suffix
      const candidate = knownPrefix + base58[i] + base58[j] + base58[k] + "11111"

      // Repair the checksum
      const repaired = repairChecksumAndValidate(candidate)

      // Check if valid and matches prefix
      if (repaired && repaired.startsWith(knownPrefix)) {
        // Found a valid candidate!
      }
    }
  }
}
```

### Fund Sweeping Process

Once valid WIF keys are recovered:

1. **Derive Address**: Calculate the Bitcoin address from the private key
2. **Query UTXOs**: Check WhatsOnChain API for unspent transaction outputs
3. **Build Transaction**: Create a BEEF (Blockchain Encoded Exchange Format) transaction
4. **Sign Inputs**: Use P2PKH unlocking scripts with the recovered private key
5. **Broadcast**: Send the transaction via WalletClient (Metanet Desktop integration)

### Rate Limiting

The implementation includes intelligent rate limiting for API requests:
- Minimum 334ms interval between requests (~3 requests/second)
- Queued request processing to avoid overwhelming the API
- Proper error handling and retry logic

## Usage

```bash
# Install dependencies
npm install

# Run the sweep tool with a known WIF prefix
npx tsx sweep_cli.ts <knownPrefix>

# Example (with a 44-character prefix)
npx tsx sweep_cli.ts L4DRvjd4YXvZuRKwYQHv7catHjVTW3GRwfrAsreQW
```

### Output

The tool outputs JSON for each swept transaction:
```json
{
  "address": "1A2B3C...",
  "balance": 50000,
  "txid": "abc123def456..."
}
```

And a summary on stderr:
```json
{
  "knownPrefix": "L4DRvjd4YXvZuRKwYQHv7catHjVTW3GRwfrAsreQW",
  "unknownSuffixLength": 8,
  "varyingChars": 3,
  "maxAttempts": 195112,
  "attemptCount": 195112,
  "validCount": 42,
  "uniqueResults": 42,
  "fundedCount": 1,
  "sweptCount": 1
}
```

## Security Implications

This demonstrates several important security principles:

### What This Shows

1. **Partial key exposure is critical**: Revealing 44/52 characters (85%) of a WIF key makes it recoverable
2. **Checksum repair enables optimization**: The Base58Check format allows testing invalid checksums
3. **Search space matters**: 195K attempts is trivially small for modern computers

### What This Doesn't Break

- **Full entropy**: A complete 52-character WIF remains secure (58^52 combinations)
- **Proper key storage**: Keys stored securely (hardware wallets, encrypted storage) are safe
- **Standard usage**: This attack requires **knowing most of the key** - extremely rare in practice

### Lessons Learned

1. **Never expose partial private keys**: Even "partial" information can be catastrophic
2. **Air-gap sensitive operations**: Generate and store keys offline
3. **Use key derivation**: HD wallets (BIP32/44) avoid reusing keys
4. **Validate WIF carefully**: The checksum is for error detection, not security

## Technical Details

### Technologies Used

- **@bsv/sdk** (v1.9.29): Bitcoin SV TypeScript SDK
- **WalletClient**: Integration with Metanet Desktop wallet
- **WhatsOnChain API**: Blockchain data and transaction broadcasting
- **BEEF Format**: Efficient blockchain proof encoding

### Project Structure

```
prize/
├── sweep_cli.ts    # Main key recovery and sweep tool
├── package.json    # Dependencies and project metadata
└── .gitignore      # Git ignore rules
```

### Key Functions

- `repairChecksumAndValidate()`: Base58 decode, checksum repair, validation
- `queuedFetch()`: Rate-limited API request queue
- `sweepKeyIfFunded()`: UTXO lookup, transaction creation, signing, broadcasting

## Development History

The solution evolved through several commits:

1. **2f4050f**: Initial random guessing approach (2M attempts)
2. **d077116**: Fixed WIF comparison using canonical `.toWif()`
3. **11aa86b**: Major breakthrough - implemented 3-char variation + checksum repair
4. **900b083**: Added CLI tool with WhatsOnChain integration
5. **01b4de1**: Complete sweep functionality with WalletClient
6. **86f8938**: Prize claimed with provider configuration
7. **859689c**: Cleanup and documentation

## Educational Purpose

This repository is for **educational and security research purposes only**. It demonstrates:

- Bitcoin key encoding and checksums
- Search space analysis and optimization
- Transaction construction and signing
- Responsible disclosure of cryptographic vulnerabilities

## Prerequisites

- Node.js 18+ (for native `fetch` support)
- Metanet Desktop (or compatible WalletClient provider)
- Active internet connection (for blockchain API access)

## License

ISC

## Disclaimer

This tool is provided for educational purposes. Never use it on keys you don't own. Unauthorized access to Bitcoin wallets is illegal. Always follow responsible disclosure practices when discovering security vulnerabilities.
