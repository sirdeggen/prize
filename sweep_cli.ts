import { Hash, PrivateKey, Utils } from '@bsv/sdk'

const base58chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

const isBase58String = (s: string): boolean => {
    for (const c of s) {
        if (!base58chars.includes(c)) return false
    }
    return true
}

const repairChecksumAndValidate = (candidateWif: string): string | null => {
    const decoded = Utils.fromBase58(candidateWif) as number[]
    if (decoded.length < 5) return null

    const payload = decoded.slice(0, -4)
    const payloadBytes = Uint8Array.from(payload)
    const checksumBytes = Hash.hash256(payloadBytes).slice(0, 4)

    const repairedBytes = new Uint8Array(payloadBytes.length + 4)
    repairedBytes.set(payloadBytes, 0)
    repairedBytes.set(checksumBytes, payloadBytes.length)

    const repairedWif = Utils.toBase58(Array.from(repairedBytes))

    try {
        PrivateKey.fromWif(repairedWif)
        return repairedWif
    } catch {
        return null
    }
}

const knownPrefix = process.argv[2]
if (!knownPrefix) {
    console.error('Usage: ts-node sweep_cli.ts <knownPrefix>')
    process.exit(1)
}

if (!isBase58String(knownPrefix)) {
    console.error('knownPrefix must be a Base58 string')
    process.exit(1)
}

const totalWifLength = 52
if (knownPrefix.length >= totalWifLength) {
    console.error(`knownPrefix length must be < ${totalWifLength}`)
    process.exit(1)
}

const unknownSuffixLength = totalWifLength - knownPrefix.length
const varyingChars = Math.min(3, unknownSuffixLength)
const fixedSuffix = '1'.repeat(Math.max(0, unknownSuffixLength - varyingChars))

const maxAttempts =
    varyingChars === 1
        ? base58chars.length
        : varyingChars === 2
            ? base58chars.length * base58chars.length
            : base58chars.length * base58chars.length * base58chars.length

let attemptCount = 0
let validCount = 0

const results = new Set<string>()

for (let i = 0; i < base58chars.length; i++) {
    const jMax = varyingChars >= 2 ? base58chars.length : 1
    for (let j = 0; j < jMax; j++) {
        const kMax = varyingChars >= 3 ? base58chars.length : 1
        for (let k = 0; k < kMax; k++) {
            attemptCount++

            const guessedPrefix =
                varyingChars === 1
                    ? base58chars[i]
                    : varyingChars === 2
                        ? base58chars[i] + base58chars[j]
                        : base58chars[i] + base58chars[j] + base58chars[k]

            const candidateWif = knownPrefix + guessedPrefix + fixedSuffix
            const repairedWif = repairChecksumAndValidate(candidateWif)
            if (!repairedWif) continue

            if (!repairedWif.startsWith(knownPrefix)) continue

            validCount++
            results.add(repairedWif)
        }
    }
}

console.error(
    JSON.stringify(
        {
            knownPrefix,
            unknownSuffixLength,
            varyingChars,
            maxAttempts,
            attemptCount,
            validCount,
            uniqueResults: results.size
        },
        null,
        2
    )
)
