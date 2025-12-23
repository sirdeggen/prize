import { PrivateKey } from '@bsv/sdk'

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

const randomBase58Char = (): string =>
    base58chars.charAt(Math.floor(Math.random() * base58chars.length))

const randomBase58String = (length: number): string => {
    let s = ''
    for (let i = 0; i < length; i++) s += randomBase58Char()
    return s
}

// Search strategy:
// 1) Guess the unknown suffix characters.
// 2) Build a candidate WIF string: `knownPrefix + guessedSuffix`.
// 3) Validate using `PrivateKey.fromWif(candidateWif)`.
//    This is important because WIF is Base58Check: most random strings decode to an invalid checksum.
// 4) Stop once the candidate matches the target.
const maxAttempts = 2_000_000
let attemptCount = 0

let foundKey: PrivateKey | null = null
let foundWif: string | null = null

while (attemptCount < maxAttempts) {
    attemptCount++

    const guessedSuffix = randomBase58String(unknownSuffixLength)
    const candidateWif = knownPrefix + guessedSuffix

    // Most candidates will throw due to invalid checksum / invalid format.
    let candidateKey: PrivateKey
    try {
        candidateKey = PrivateKey.fromWif(candidateWif)
    } catch {
        continue
    }

    // Candidate is a syntactically valid WIF; now check if it's the one we want.
    // Compare using canonical encoding produced by the SDK.
    if (candidateKey.toWif() === targetWif) {
        foundKey = candidateKey
        foundWif = candidateKey.toWif()
        break
    }

    if (attemptCount % 50_000 === 0) {
        console.log({ attemptCount, guessedSuffix })
    }
}

if (foundKey === null || foundWif === null) {
    throw new Error(`Not found within maxAttempts=${maxAttempts}`)
}

console.log({ foundWif, attemptCount })