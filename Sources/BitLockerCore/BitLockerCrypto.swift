import Foundation
import CommonCrypto
import CryptoKit

/// Hardware-accelerated cryptographic primitives for BitLocker:
/// - SHA-256 & 1,048,576-round BitLocker Key Stretching
/// - Recovery Password (48-digit) validation & binary decoding
/// - RFC 3610 AES-CCM (for VMK & FVEK unwrap/wrap)
/// - AES-CBC (with per-sector encrypted offset IV)
/// - AES-XTS (IEEE P1619 GF(2^128) tweak)
public enum BitLockerCrypto {

    public static let stretchIterations = 0x100000 // 1,048,576

    // MARK: - Key Derivation

    /// Derives the initial 32-byte hash from a user passphrase: SHA256(SHA256(UTF16LE(password))).
    public static func initialHashFromPassword(_ password: String) -> Data {
        let utf16Units = Array(password.utf16)
        var utf16Data = Data(capacity: utf16Units.count * 2)
        for unit in utf16Units {
            utf16Data.append(UInt8(unit & 0xFF))
            utf16Data.append(UInt8((unit >> 8) & 0xFF))
        }
        let first = Data(SHA256.hash(data: utf16Data))
        return Data(SHA256.hash(data: first))
    }

    /// Parses and validates a 48-digit BitLocker recovery password (hyphens/spaces optional)
    /// and returns its 32-byte SHA-256 initial hash.
    public static func initialHashFromRecoveryPassword(_ recoveryPassword: String) throws -> Data {
        let digitsOnly = recoveryPassword.filter(\.isNumber)
        guard digitsOnly.count == 48 else {
            throw BitLockerError.invalidRecoveryPasswordFormat
        }

        var intermediate = Data(capacity: 16)
        var idx = digitsOnly.startIndex
        for _ in 0..<8 {
            let nextIdx = digitsOnly.index(idx, offsetBy: 6)
            let groupStr = String(digitsOnly[idx..<nextIdx])
            guard let value = UInt32(groupStr), value % 11 == 0 else {
                throw BitLockerError.invalidRecoveryPasswordFormat
            }
            let decoded = value / 11
            guard decoded <= UInt32(UInt16.max) else {
                throw BitLockerError.invalidRecoveryPasswordFormat
            }
            let word = UInt16(decoded)
            intermediate.append(UInt8(word & 0xFF))
            intermediate.append(UInt8((word >> 8) & 0xFF))
            idx = nextIdx
        }

        return Data(SHA256.hash(data: intermediate))
    }

    /// Performs BitLocker key stretching (1,048,576 rounds of SHA-256) with a 16-byte salt.
    /// Iterative state: `hash_0 = 0x00 * 32`, `hash_{i+1} = SHA256(hash_i || initialHash || salt || LE64(i))`.
    public static func stretchKey(
        initialHash: Data,
        salt: Data,
        iterations: Int = stretchIterations
    ) throws -> Data {
        guard initialHash.count == 32, salt.count == 16 else {
            throw BitLockerError.cryptoFailure("Invalid hash or salt length for key stretching.")
        }

        var buffer = Data(count: 32 + 32 + 16 + 8) // 88 bytes
        buffer.replaceSubrange(32..<64, with: initialHash)
        buffer.replaceSubrange(64..<80, with: salt)

        var currentHash = Data(count: 32)
        buffer.withUnsafeMutableBytes { bufPtr in
            guard let base = bufPtr.baseAddress else { return }
            let hashOut = base.assumingMemoryBound(to: UInt8.self)
            let iterPtr = base.advanced(by: 80).assumingMemoryBound(to: UInt64.self)

            for i in 0..<UInt64(iterations) {
                iterPtr.pointee = i.littleEndian
                CC_SHA256(base, CC_LONG(88), hashOut)
            }
            currentHash.withUnsafeMutableBytes { outPtr in
                if let outBase = outPtr.baseAddress {
                    memcpy(outBase, base, 32)
                }
            }
        }
        return currentHash
    }

    // MARK: - AES-ECB Block Primitive (Hardware Accelerated via CommonCrypto)

    public static func aesECBEncryptBlock(key: Data, block: Data) throws -> Data {
        guard block.count == 16 else {
            throw BitLockerError.cryptoFailure("AES block must be 16 bytes.")
        }
        var out = Data(count: 16)
        var outLen = 0
        let status = out.withUnsafeMutableBytes { outPtr in
            block.withUnsafeBytes { inPtr in
                key.withUnsafeBytes { keyPtr in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyPtr.baseAddress, key.count,
                        nil,
                        inPtr.baseAddress, 16,
                        outPtr.baseAddress, 16,
                        &outLen
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw BitLockerError.cryptoFailure("AES-ECB failed with status \(status).")
        }
        return out
    }

    // MARK: - RFC 3610 AES-CCM (for VMK / FVEK)

    /// Decrypts and authenticates an AES-CCM blob (BitLocker uses 12-byte nonce, 16-byte MAC, L=3).
    public static func aesCCMDecrypt(
        key: Data,
        nonce: Data,
        mac: Data,
        ciphertext: Data
    ) throws -> Data {
        guard nonce.count == 12, mac.count == 16 else {
            throw BitLockerError.cryptoFailure("Invalid AES-CCM nonce or MAC size.")
        }
        // L = 15 - nonce.count = 3, M = mac.count = 16
        let l = 15 - nonce.count
        let m = mac.count

        // Counter block A_0: flags = L - 1, nonce (12B), counter = 0 (3B)
        var ctrBlock = Data(count: 16)
        ctrBlock[0] = UInt8(l - 1)
        ctrBlock.replaceSubrange(1..<13, with: nonce)

        let s0 = try aesECBEncryptBlock(key: key, block: ctrBlock)

        // Decrypt ciphertext using CTR starting at counter = 1
        var plaintext = Data(count: ciphertext.count)
        let blockCount = (ciphertext.count + 15) / 16
        for i in 0..<blockCount {
            let ctr = UInt32(i + 1)
            ctrBlock[13] = UInt8((ctr >> 16) & 0xFF)
            ctrBlock[14] = UInt8((ctr >> 8) & 0xFF)
            ctrBlock[15] = UInt8(ctr & 0xFF)
            let keystream = try aesECBEncryptBlock(key: key, block: ctrBlock)

            let start = i * 16
            let end = min(start + 16, ciphertext.count)
            for j in start..<end {
                plaintext[j] = ciphertext[j] ^ keystream[j - start]
            }
        }

        // Compute CBC-MAC over B_0 || plaintext
        // B_0: flags = (0 << 6) | (((M - 2) / 2) << 3) | (L - 1), nonce (12B), message length (3B big-endian)
        var b0 = Data(count: 16)
        b0[0] = UInt8((((m - 2) / 2) << 3) | (l - 1))
        b0.replaceSubrange(1..<13, with: nonce)
        let msgLen = ciphertext.count
        b0[13] = UInt8((msgLen >> 16) & 0xFF)
        b0[14] = UInt8((msgLen >> 8) & 0xFF)
        b0[15] = UInt8(msgLen & 0xFF)

        var cbcState = try aesECBEncryptBlock(key: key, block: b0)
        for i in 0..<blockCount {
            let start = i * 16
            let end = min(start + 16, plaintext.count)
            var padded = Data(count: 16)
            for j in start..<end {
                padded[j - start] = plaintext[j]
            }
            for k in 0..<16 {
                padded[k] ^= cbcState[k]
            }
            cbcState = try aesECBEncryptBlock(key: key, block: padded)
        }

        var computedMac = Data(count: 16)
        for k in 0..<16 {
            computedMac[k] = cbcState[k] ^ s0[k]
        }

        guard constantTimeEqual(computedMac, mac) else {
            throw BitLockerError.incorrectPassphraseOrKey
        }
        return plaintext
    }

    /// Encrypts and authenticates plaintext using RFC 3610 AES-CCM (used in tests & key wrapping).
    public static func aesCCMEncrypt(
        key: Data,
        nonce: Data,
        plaintext: Data
    ) throws -> FVEAESCCMBlob {
        guard nonce.count == 12 else {
            throw BitLockerError.cryptoFailure("Invalid AES-CCM nonce size.")
        }
        let l = 3
        let m = 16

        var b0 = Data(count: 16)
        b0[0] = UInt8((((m - 2) / 2) << 3) | (l - 1))
        b0.replaceSubrange(1..<13, with: nonce)
        let msgLen = plaintext.count
        b0[13] = UInt8((msgLen >> 16) & 0xFF)
        b0[14] = UInt8((msgLen >> 8) & 0xFF)
        b0[15] = UInt8(msgLen & 0xFF)

        var cbcState = try aesECBEncryptBlock(key: key, block: b0)
        let blockCount = (plaintext.count + 15) / 16
        for i in 0..<blockCount {
            let start = i * 16
            let end = min(start + 16, plaintext.count)
            var padded = Data(count: 16)
            for j in start..<end {
                padded[j - start] = plaintext[j]
            }
            for k in 0..<16 {
                padded[k] ^= cbcState[k]
            }
            cbcState = try aesECBEncryptBlock(key: key, block: padded)
        }

        var ctrBlock = Data(count: 16)
        ctrBlock[0] = UInt8(l - 1)
        ctrBlock.replaceSubrange(1..<13, with: nonce)
        let s0 = try aesECBEncryptBlock(key: key, block: ctrBlock)

        var mac = Data(count: 16)
        for k in 0..<16 {
            mac[k] = cbcState[k] ^ s0[k]
        }

        var ciphertext = Data(count: plaintext.count)
        for i in 0..<blockCount {
            let ctr = UInt32(i + 1)
            ctrBlock[13] = UInt8((ctr >> 16) & 0xFF)
            ctrBlock[14] = UInt8((ctr >> 8) & 0xFF)
            ctrBlock[15] = UInt8(ctr & 0xFF)
            let keystream = try aesECBEncryptBlock(key: key, block: ctrBlock)
            let start = i * 16
            let end = min(start + 16, plaintext.count)
            for j in start..<end {
                ciphertext[j] = plaintext[j] ^ keystream[j - start]
            }
        }

        return FVEAESCCMBlob(nonce: nonce, mac: mac, ciphertext: ciphertext)
    }

    // MARK: - Sector Encryption / Decryption (AES-CBC & AES-XTS)

    /// Decrypts a single sector using the volume's cipher and FVEK.
    public static func decryptSector(
        _ sectorData: Data,
        sectorOffsetBytes: UInt64,
        cipher: BitLockerCipher,
        fvek: Data
    ) throws -> Data {
        switch cipher {
        case .aesCbc128, .aesCbc256:
            return try aesCBCSector(
                sectorData,
                sectorOffsetBytes: sectorOffsetBytes,
                key: fvek,
                encrypt: false
            )
        case .aesXts128, .aesXts256:
            return try aesXTSSector(
                sectorData,
                sectorOffsetBytes: sectorOffsetBytes,
                key: fvek,
                encrypt: false
            )
        case .aesCbc128WithDiffuser, .aesCbc256WithDiffuser:
            throw BitLockerError.unsupportedCipher(cipher.rawValue)
        }
    }

    /// Encrypts a single sector using the volume's cipher and FVEK.
    public static func encryptSector(
        _ sectorData: Data,
        sectorOffsetBytes: UInt64,
        cipher: BitLockerCipher,
        fvek: Data
    ) throws -> Data {
        switch cipher {
        case .aesCbc128, .aesCbc256:
            return try aesCBCSector(
                sectorData,
                sectorOffsetBytes: sectorOffsetBytes,
                key: fvek,
                encrypt: true
            )
        case .aesXts128, .aesXts256:
            return try aesXTSSector(
                sectorData,
                sectorOffsetBytes: sectorOffsetBytes,
                key: fvek,
                encrypt: true
            )
        case .aesCbc128WithDiffuser, .aesCbc256WithDiffuser:
            throw BitLockerError.unsupportedCipher(cipher.rawValue)
        }
    }

    private static func aesCBCSector(
        _ input: Data,
        sectorOffsetBytes: UInt64,
        key: Data,
        encrypt: Bool
    ) throws -> Data {
        var offsetBlock = Data(count: 16)
        var le = sectorOffsetBytes.littleEndian
        withUnsafeBytes(of: &le) { ptr in
            offsetBlock.replaceSubrange(0..<8, with: ptr)
        }
        let iv = try aesECBEncryptBlock(key: key, block: offsetBlock)

        var output = Data(count: input.count)
        var outLen = 0
        let status = output.withUnsafeMutableBytes { outPtr in
            input.withUnsafeBytes { inPtr in
                key.withUnsafeBytes { keyPtr in
                    iv.withUnsafeBytes { ivPtr in
                        CCCrypt(
                            CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(0), // Raw CBC without PKCS7 padding
                            keyPtr.baseAddress, key.count,
                            ivPtr.baseAddress,
                            inPtr.baseAddress, input.count,
                            outPtr.baseAddress, input.count,
                            &outLen
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else {
            throw BitLockerError.cryptoFailure("AES-CBC sector operation failed (\(status)).")
        }
        return output
    }

    private static func aesXTSSector(
        _ input: Data,
        sectorOffsetBytes: UInt64,
        key: Data,
        encrypt: Bool
    ) throws -> Data {
        guard input.count % 16 == 0, key.count == 32 || key.count == 64 else {
            throw BitLockerError.cryptoFailure("Invalid AES-XTS input or key size.")
        }
        let half = key.count / 2
        let key1 = key.subdata(in: 0..<half)
        let key2 = key.subdata(in: half..<key.count)

        var offsetBlock = Data(count: 16)
        var le = sectorOffsetBytes.littleEndian
        withUnsafeBytes(of: &le) { ptr in
            offsetBlock.replaceSubrange(0..<8, with: ptr)
        }
        var tweak = try aesECBEncryptBlock(key: key2, block: offsetBlock)

        let blockCount = input.count / 16
        var tweaked = Data(count: input.count)
        for i in 0..<blockCount {
            let base = i * 16
            for k in 0..<16 {
                tweaked[base + k] = input[input.startIndex + base + k] ^ tweak[k]
            }
            if i + 1 < blockCount {
                gf128MulX(&tweak)
            }
        }

        // Bulk AES-ECB across the entire sector in one CommonCrypto call
        let byteCount = input.count
        var ecbOut = Data(count: byteCount)
        var outLen = 0
        let status = ecbOut.withUnsafeMutableBytes { outPtr in
            tweaked.withUnsafeBytes { inPtr in
                key1.withUnsafeBytes { keyPtr in
                    CCCrypt(
                        CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyPtr.baseAddress, key1.count,
                        nil,
                        inPtr.baseAddress, byteCount,
                        outPtr.baseAddress, byteCount,
                        &outLen
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw BitLockerError.cryptoFailure("AES-XTS ECB core failed (\(status)).")
        }

        // Re-apply tweak sequence
        tweak = try aesECBEncryptBlock(key: key2, block: offsetBlock)
        for i in 0..<blockCount {
            let base = i * 16
            for k in 0..<16 {
                ecbOut[base + k] ^= tweak[k]
            }
            if i + 1 < blockCount {
                gf128MulX(&tweak)
            }
        }
        return ecbOut
    }

    /// Multiplies a 128-bit little-endian tweak by x in GF(2^128) with polynomial x^128 + x^7 + x^2 + x + 1 (0x87).
    private static func gf128MulX(_ tweak: inout Data) {
        var carry: UInt8 = 0
        for i in 0..<16 {
            let nextCarry = (tweak[i] & 0x80) != 0 ? UInt8(1) : UInt8(0)
            tweak[i] = (tweak[i] << 1) | carry
            carry = nextCarry
        }
        if carry != 0 {
            tweak[0] ^= 0x87
        }
    }

    /// Securely zeroes sensitive key material in memory.
    public static func secureZero(_ data: inout Data) {
        data.withUnsafeMutableBytes { ptr in
            if let base = ptr.baseAddress, ptr.count > 0 {
                memset_s(base, ptr.count, 0, ptr.count)
            }
        }
        data = Data()
    }

    private static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count {
            diff |= a[a.startIndex + i] ^ b[b.startIndex + i]
        }
        return diff == 0
    }
}
