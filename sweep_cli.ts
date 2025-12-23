import { Beef, Hash, P2PKH, PrivateKey, Transaction, Utils, WalletClient, type CreateActionInput, type PositiveIntegerOrZero, type SignActionSpend } from '@bsv/sdk'

const base58chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

const maybeFetch: unknown = (globalThis as any).fetch
if (typeof maybeFetch !== 'function') {
    throw new Error('Global fetch() is not available. Use Node 18+ or provide a fetch polyfill.')
}

const fetchImpl: (input: string) => Promise<any> = (maybeFetch as (input: string) => Promise<any>).bind(globalThis)

const requestQueue: { url: string; resolve: (value: any) => void; reject: (reason?: unknown) => void }[] = []
let isProcessing = false
let lastRequestTime = 0
const MIN_INTERVAL = 334

async function queuedFetch(url: string): Promise<any> {
    return new Promise((resolve, reject) => {
        requestQueue.push({ url, resolve, reject })
        if (!isProcessing) {
            processQueue()
        }
    })
}

async function processQueue() {
    isProcessing = true
    while (requestQueue.length > 0) {
        const now = Date.now()
        const timeSinceLast = now - lastRequestTime
        if (timeSinceLast < MIN_INTERVAL) {
            await new Promise(resolve => setTimeout(resolve, MIN_INTERVAL - timeSinceLast))
        }
        lastRequestTime = Date.now()
        const item = requestQueue.shift()!
        try {
            const response = await fetchImpl(item.url)
            item.resolve(response)
        } catch (error) {
            item.reject(error)
        }
    }
    isProcessing = false
}

interface wocUTXO {
    height: number
    tx_pos: number
    tx_hash: string
    value: number
    isSpentInMempoolTx: boolean
}

interface utxoResponse {
    address: string
    error: string
    result: wocUTXO[]
    script: string
}

const wallet = new WalletClient('auto', 'deggen.com')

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

const sweepKeyIfFunded = async (wif: string): Promise<{ address: string; balance: number; sweptTxid?: string }> => {
    const privKey = PrivateKey.fromWif(wif)
    const address = privKey.toAddress().toString()

    const unspentRes = await queuedFetch(`https://api.whatsonchain.com/v1/bsv/main/address/${address}/unspent/all`)
    const utxos = (await unspentRes.json()) as utxoResponse
    const spendable = (utxos.result || []).filter(u => !u.isSpentInMempoolTx)
    const balance = spendable.reduce((sum, u) => sum + u.value, 0)

    if (spendable.length === 0) {
        return { address, balance: 0 }
    }

    const utxosByTxid: { [txid: string]: { vout: number; value: number }[] } = {}
    spendable.forEach(u => {
        if (!utxosByTxid[u.tx_hash]) utxosByTxid[u.tx_hash] = []
        utxosByTxid[u.tx_hash].push({ vout: u.tx_pos, value: u.value })
    })

    const beef = new Beef()
    const inputs: CreateActionInput[] = []

    for (const [txid, list] of Object.entries(utxosByTxid)) {
        const beefRes = await queuedFetch(`https://api.whatsonchain.com/v1/bsv/main/tx/${txid}/beef`)
        const beefHex = await beefRes.text()
        const beefBytes = Utils.toArray(beefHex, 'hex')
        beef.mergeBeef(beefBytes)

        list.forEach(utxo => {
            inputs.push({
                inputDescription: 'from sweep_cli',
                unlockingScriptLength: 108,
                outpoint: txid + '.' + String(utxo.vout)
            })
        })
    }

    const { authenticated } = await wallet.isAuthenticated()
    if (!authenticated) {
        throw new Error('Unable to connect to wallet. Please run Metanet Desktop (or your local WalletClient provider).')
    }

    const { signableTransaction } = await wallet.createAction({
        inputBEEF: beef.toBinary(),
        description: 'Ingesting swept funds from recovered key',
        inputs
    })

    if (!signableTransaction) {
        throw new Error('Failed to create action')
    }

    const tx = Transaction.fromAtomicBEEF(signableTransaction.tx)

    tx.inputs.forEach(input => {
        input.unlockingScriptTemplate = new P2PKH().unlock(privKey)
    })

    await tx.sign()

    const spends: Record<PositiveIntegerOrZero, SignActionSpend> = {}
    tx.inputs.forEach((input, index) => {
        spends[index as PositiveIntegerOrZero] = {
            unlockingScript: input.unlockingScript!.toHex()
        }
    })

    const { txid } = await wallet.signAction({
        reference: signableTransaction.reference,
        spends,
        options: {
            acceptDelayedBroadcast: false,
            returnTXIDOnly: true
        }
    })

    if (!txid) {
        throw new Error('Failed to broadcast transaction')
    }

    return { address, balance, sweptTxid: txid }
}

;(async () => {
    const funded: { wif: string; address: string; balance: number }[] = []
    const swept: { wif: string; address: string; balance: number; txid: string }[] = []

    for (const wif of results) {
        const privKey = PrivateKey.fromWif(wif)
        const address = privKey.toAddress().toString()
        const unspentRes = await queuedFetch(`https://api.whatsonchain.com/v1/bsv/main/address/${address}/unspent/all`)
        const utxos = (await unspentRes.json()) as utxoResponse
        const spendable = (utxos.result || []).filter(u => !u.isSpentInMempoolTx)
        const balance = spendable.reduce((sum, u) => sum + u.value, 0)
        if (balance <= 0) continue

        funded.push({ wif, address, balance })

        const res = await sweepKeyIfFunded(wif)
        if (res.sweptTxid) {
            swept.push({ wif, address: res.address, balance: res.balance, txid: res.sweptTxid })
            console.log(JSON.stringify({ address: res.address, balance: res.balance, txid: res.sweptTxid }))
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
                uniqueResults: results.size,
                fundedCount: funded.length,
                sweptCount: swept.length
            },
            null,
            2
        )
    )
})().catch(err => {
    console.error(err)
    process.exit(1)
})
