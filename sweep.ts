import { Hash, PrivateKey, Utils } from '@bsv/sdk'

const key = PrivateKey.fromWif('L4DRvjd4YXvZuRKwYQHv7catHjVTW3GRwfrAsreQWHeZkQVCsSaN')
const targetWif = key.toWif()

console.log(targetWif)

// Split the WIF into slices so we can pretend we only know the first 44 chars.
// A compressed mainnet WIF is typically 52 chars.
const one = targetWif.slice(0, 11)
const two = targetWif.slice(11, 22)
const three = targetWif.slice(22, 33)
const four = targetWif.slice(33, 44)
const five = targetWif.slice(44)

// In this script we assume `one..four` are known and `five` (the last slice) is unknown.
const knownPrefix = one + two + three + four
const unknownSuffixLength = five.length

console.log({
    one,
    two,
    three,
    four,
    five,
    knownPrefix,
    unknownSuffixLength
})

// Base58 alphabet (no 0/O/I/l). WIF is Base58Check encoded using this alphabet.
const base58chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

// Search strategy:
// 1) Only vary the first 3 Base58 characters of the unknown suffix.
// 2) Keep the rest of the suffix fixed to "1" to reduce the search space.
// 3) Build a *broken* candidate WIF string: `knownPrefix + guessedSuffix`.
// 4) Decode the broken candidate as raw Base58 bytes, then drop the last 4 bytes.
//    Those last 4 bytes are the checksum, and (for our guessed strings) it's almost always wrong.
// 5) Recompute the correct checksum for the remaining payload bytes and re-encode.
// 6) Validate/compare using `PrivateKey.fromWif(repairedWif)`.
const varyingChars = Math.min(3, unknownSuffixLength)
const fixedChar = '1'
const fixedSuffix = fixedChar.repeat(Math.max(0, unknownSuffixLength - varyingChars))

const maxAttempts =
    varyingChars === 1
        ? base58chars.length
        : varyingChars === 2
            ? base58chars.length * base58chars.length
            : base58chars.length * base58chars.length * base58chars.length
let attemptCount = 0

let foundKey: PrivateKey | null = null
let foundWif: string | null = null
let foundSuffix: string | null = null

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
            const guessedSuffix = guessedPrefix + fixedSuffix
            const candidateWif = knownPrefix + guessedSuffix

            if (attemptCount % 1000 === 0) {
                console.log({ attemptCount, guessedPrefix })
            }

            // Decode as raw Base58 bytes.
            const decoded = Utils.fromBase58(candidateWif) as number[]

            // A compressed WIF is typically 38 bytes when decoded:
            // 1(version) + 32(privkey) + 1(compressed-flag) + 4(checksum)
            if (decoded.length < 5) continue

            // Drop the (wrong) checksum and recompute it from the payload.
            const payload = decoded.slice(0, -4)
            const payloadBytes = Uint8Array.from(payload)
            const checksumBytes = Hash.hash256(payloadBytes).slice(0, 4)

            const repairedBytes = new Uint8Array(payloadBytes.length + 4)
            repairedBytes.set(payloadBytes, 0)
            repairedBytes.set(checksumBytes, payloadBytes.length)

            const repairedWif = Utils.toBase58(Array.from(repairedBytes))

            let candidateKey: PrivateKey
            try {
                candidateKey = PrivateKey.fromWif(repairedWif)
            } catch {
                continue
            }

            if (candidateKey.toWif() === targetWif) {
                foundKey = candidateKey
                foundWif = candidateKey.toWif()
                foundSuffix = foundWif.slice(44)
                break
            }
        }

        if (foundKey !== null && foundWif !== null) {
            break
        }
    }

    if (foundKey !== null && foundWif !== null) {
        break
    }
}

if (foundKey === null || foundWif === null || foundSuffix === null) {
    throw new Error(`Not found within maxAttempts=${maxAttempts}. Tried=${attemptCount}`)
}

console.log({ foundWif, foundSuffix, attemptCount })