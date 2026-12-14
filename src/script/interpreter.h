// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_INTERPRETER_H
#define BITCOIN_SCRIPT_INTERPRETER_H

#include <consensus/amount.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/verify_flags.h>
#include <sync.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

class CPubKey;
class XOnlyPubKey;

/** Signature hash types/flags */
enum
{
    SIGHASH_ALL = 1,
    SIGHASH_NONE = 2,
    SIGHASH_SINGLE = 3,
    SIGHASH_ANYONECANPAY = 0x80,

    SIGHASH_DEFAULT = 0, //!< Taproot only; implied when sighash byte is missing, and equivalent to SIGHASH_ALL
    SIGHASH_OUTPUT_MASK = 3,
    SIGHASH_INPUT_MASK = 0x80,
};

/** Script verification flags.
 *
 *  All flags are intended to be soft forks: the set of acceptable scripts under
 *  flags (A | B) is a subset of the acceptable scripts under flag (A).
 */

inline constexpr script_verify_flags SCRIPT_VERIFY_NONE{0};

enum class script_verify_flag_name : uint8_t {
    // Evaluate P2SH subscripts (BIP16).
    SCRIPT_VERIFY_P2SH,

    // Passing a non-strict-DER signature or one with undefined hashtype to a checksig operation causes script failure.
    // Evaluating a pubkey that is not (0x04 + 64 bytes) or (0x02 or 0x03 + 32 bytes) by checksig causes script failure.
    // (not used or intended as a consensus rule).
    SCRIPT_VERIFY_STRICTENC,

    // Passing a non-strict-DER signature to a checksig operation causes script failure (BIP62 rule 1)
    SCRIPT_VERIFY_DERSIG,

    // Passing a non-strict-DER signature or one with S > order/2 to a checksig operation causes script failure
    // (BIP62 rule 5).
    SCRIPT_VERIFY_LOW_S,

    // verify dummy stack item consumed by CHECKMULTISIG is of zero-length (BIP62 rule 7).
    SCRIPT_VERIFY_NULLDUMMY,

    // Using a non-push operator in the scriptSig causes script failure (BIP62 rule 2).
    SCRIPT_VERIFY_SIGPUSHONLY,

    // Require minimal encodings for all push operations (OP_0... OP_16, OP_1NEGATE where possible, direct
    // pushes up to 75 bytes, OP_PUSHDATA up to 255 bytes, OP_PUSHDATA2 for anything larger). Evaluating
    // any other push causes the script to fail (BIP62 rule 3).
    // In addition, whenever a stack element is interpreted as a number, it must be of minimal length (BIP62 rule 4).
    SCRIPT_VERIFY_MINIMALDATA,

    // Discourage use of NOPs reserved for upgrades (NOP1-10)
    //
    // Provided so that nodes can avoid accepting or mining transactions
    // containing executed NOP's whose meaning may change after a soft-fork,
    // thus rendering the script invalid; with this flag set executing
    // discouraged NOPs fails the script. This verification flag will never be
    // a mandatory flag applied to scripts in a block. NOPs that are not
    // executed, e.g.  within an unexecuted IF ENDIF block, are *not* rejected.
    // NOPs that have associated forks to give them new meaning (CLTV, CSV)
    // are not subject to this rule.
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS,

    // Require that only a single stack element remains after evaluation. This changes the success criterion from
    // "At least one stack element must remain, and when interpreted as a boolean, it must be true" to
    // "Exactly one stack element must remain, and when interpreted as a boolean, it must be true".
    // (BIP62 rule 6)
    // Note: CLEANSTACK should never be used without P2SH or WITNESS.
    // Note: WITNESS_V0 and TAPSCRIPT script execution have behavior similar to CLEANSTACK as part of their
    //       consensus rules. It is automatic there and does not need this flag.
    SCRIPT_VERIFY_CLEANSTACK,

    // Verify CHECKLOCKTIMEVERIFY
    //
    // See BIP65 for details.
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY,

    // support CHECKSEQUENCEVERIFY opcode
    //
    // See BIP112 for details
    SCRIPT_VERIFY_CHECKSEQUENCEVERIFY,

    // Support segregated witness
    //
    SCRIPT_VERIFY_WITNESS,

    // Making v1-v16 witness program non-standard
    //
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM,

    // Segwit script only: Require the argument of OP_IF/NOTIF to be exactly 0x01 or empty vector
    //
    // Note: TAPSCRIPT script execution has behavior similar to MINIMALIF as part of its consensus
    //       rules. It is automatic there and does not depend on this flag.
    SCRIPT_VERIFY_MINIMALIF,

    // Signature(s) must be empty vector if a CHECK(MULTI)SIG operation failed
    //
    SCRIPT_VERIFY_NULLFAIL,

    // Public keys in segregated witness scripts must be compressed
    //
    SCRIPT_VERIFY_WITNESS_PUBKEYTYPE,

    // Making OP_CODESEPARATOR and FindAndDelete fail any non-segwit scripts
    //
    SCRIPT_VERIFY_CONST_SCRIPTCODE,

    // Taproot/Tapscript validation (BIPs 341 & 342)
    //
    SCRIPT_VERIFY_TAPROOT,

    // Making unknown Taproot leaf versions non-standard
    //
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION,

    // Making unknown OP_SUCCESS non-standard
    SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS,

    // Making unknown public key versions (in BIP 342 scripts) non-standard
    SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE,

    // QOP: witness version 3, 32-byte programs
    SCRIPT_VERIFY_QOP,

    // QOP scripts: OP_CHECKSIGQOP in version 3 tapscript (part 2; meaningful only together with SCRIPT_VERIFY_QOP).
    // Without it, 0xbb there is OP_SUCCESS187 as in version 1 tapscript.
    SCRIPT_VERIFY_QOP_SCRIPTS,

    // Constants to point to the highest flag in use. Add new flags above this line.
    //
    SCRIPT_VERIFY_END_MARKER
};
using enum script_verify_flag_name;

inline constexpr int MAX_SCRIPT_VERIFY_FLAGS_BITS = static_cast<int>(SCRIPT_VERIFY_END_MARKER);

// assert there is still a spare bit
static_assert(0 < MAX_SCRIPT_VERIFY_FLAGS_BITS && MAX_SCRIPT_VERIFY_FLAGS_BITS <= 63);

inline constexpr script_verify_flags::value_type MAX_SCRIPT_VERIFY_FLAGS = ((script_verify_flags::value_type{1} << MAX_SCRIPT_VERIFY_FLAGS_BITS) - 1);

bool CheckSignatureEncoding(const std::vector<unsigned char> &vchSig, script_verify_flags flags, ScriptError* serror);

/** What an input records for its spent program (spec 5): a fact (E or W check with hash type 0x04), an open fact (a
 *  successful spend through an unknown leaf version) or a follower. */
enum class QOPRecordKind : uint8_t { FACT, OPEN_FACT, FOLLOWER };

/** QOP facts, open facts and followers of one transaction, keyed by the spent program.
 *  Filled during script checks, possibly from several threads; checked by QOPTxRuleOK once every input has passed. */
struct QOPTxState
{
    struct Entry { uint32_t in; std::vector<unsigned char> program; };
    mutable Mutex m;
    std::vector<Entry> facts GUARDED_BY(m), open_facts GUARDED_BY(m), followers GUARDED_BY(m);
    //! Dated W spends (spec 3.2.1): the input, its program, the day t = e * 2^14 + i, and whether the spend is a 0x04 lead.
    struct Dated { uint32_t in; std::vector<unsigned char> program; uint64_t day; bool lead; };
    std::vector<Dated> dated GUARDED_BY(m);
    //! Creation height of each spent coin, as the coins view gave it (MEMPOOL_HEIGHT for an unconfirmed parent). Filled by
    //! CheckInputScripts; read by QOPDatedRuleOK.
    std::vector<uint32_t> coin_heights GUARDED_BY(m);
    //! Transaction-wide message (spec 4), computed once per transaction by CTransaction checkers.
    bool txwide_ready GUARDED_BY(m){false};
    uint256 txwide GUARDED_BY(m);
    QOPTxState() = default;
    // Copies start empty: a copy of the precomputed data is a fresh transaction state.
    QOPTxState(const QOPTxState&) {}
    QOPTxState& operator=(const QOPTxState&) { return *this; }
    void Clear() { LOCK(m); facts.clear(); open_facts.clear(); followers.clear(); dated.clear(); coin_heights.clear(); txwide_ready = false; }
};

struct PrecomputedTransactionData
{
    //! QOP facts and followers (spec section 5)
    mutable QOPTxState m_qop;

    // BIP341 precomputed data.
    // These are single-SHA256, see https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki#cite_note-16.
    uint256 m_prevouts_single_hash;
    uint256 m_sequences_single_hash;
    uint256 m_outputs_single_hash;
    uint256 m_spent_amounts_single_hash;
    uint256 m_spent_scripts_single_hash;
    //! Whether the 5 fields above are initialized.
    bool m_bip341_taproot_ready = false;

    // BIP143 precomputed data (double-SHA256).
    uint256 hashPrevouts, hashSequence, hashOutputs;
    //! Whether the 3 fields above are initialized.
    bool m_bip143_segwit_ready = false;

    std::vector<CTxOut> m_spent_outputs;
    //! Whether m_spent_outputs is initialized.
    bool m_spent_outputs_ready = false;

    PrecomputedTransactionData() = default;

    /** Initialize this PrecomputedTransactionData with transaction data.
     *
     * @param[in]   tx             The transaction for which data is being precomputed.
     * @param[in]   spent_outputs  The CTxOuts being spent, one for each tx.vin, in order.
     * @param[in]   force          Whether to precompute data for all optional features,
     *                             regardless of what is in the inputs (used at signing
     *                             time, when the inputs aren't filled in yet). */
    template <class T>
    void Init(const T& tx, std::vector<CTxOut>&& spent_outputs, bool force = false);

    template <class T>
    explicit PrecomputedTransactionData(const T& tx);
};

enum class SigVersion
{
    BASE = 0,        //!< Bare scripts and BIP16 P2SH-wrapped redeemscripts
    WITNESS_V0 = 1,  //!< Witness v0 (P2WPKH and P2WSH); see BIP 141
    TAPROOT = 2,     //!< Witness v1 with 32-byte program, not BIP16 P2SH-wrapped, key path spending; see BIP 341
    TAPSCRIPT = 3,   //!< Witness v1 with 32-byte program, not BIP16 P2SH-wrapped, script path spending, leaf version 0xc0; see BIP 342
};

struct ScriptExecutionData
{
    //! Whether m_tapleaf_hash is initialized.
    bool m_tapleaf_hash_init = false;
    //! The tapleaf hash.
    uint256 m_tapleaf_hash;

    //! Whether m_codeseparator_pos is initialized.
    bool m_codeseparator_pos_init = false;
    //! Opcode position of the last executed OP_CODESEPARATOR (or 0xFFFFFFFF if none executed).
    uint32_t m_codeseparator_pos;

    //! Whether m_annex_present and (when needed) m_annex_hash are initialized.
    bool m_annex_init = false;
    //! Whether an annex is present.
    bool m_annex_present;
    //! Hash of the annex data.
    uint256 m_annex_hash;

    //! Whether m_validation_weight_left is initialized.
    bool m_validation_weight_left_init = false;

    /** Whether this tapscript runs in a QOP (witness version 3) leaf with SCRIPT_VERIFY_QOP_SCRIPTS, where OP_CHECKSIGQOP is defined. */
    bool m_qop = false;
    //! How much validation weight is left (decremented for every successful non-empty signature check).
    int64_t m_validation_weight_left;

    //! The hash of the corresponding output
    std::optional<uint256> m_output_hash;
};

/** Signature hash sizes */
inline constexpr size_t WITNESS_V0_SCRIPTHASH_SIZE = 32;
inline constexpr size_t WITNESS_V0_KEYHASH_SIZE = 20;
inline constexpr size_t WITNESS_V1_TAPROOT_SIZE = 32;

inline constexpr uint8_t TAPROOT_LEAF_MASK = 0xfe;
inline constexpr uint8_t TAPROOT_LEAF_TAPSCRIPT = 0xc0;
// QOP (witness version 3) leaf versions and hash type (spec 3 and 4)
inline constexpr uint8_t QOP_LEAF_E = 0xe2;
inline constexpr uint8_t QOP_LEAF_W = 0xe4;
/** Signature-cache digest kinds: the two leaf versions, the tree form of W (0xe5, never a leaf version since
 *  leaf versions are even), and OP_CHECKSIGQOP. */
inline constexpr uint8_t QOP_CACHE_KIND_E = QOP_LEAF_E;
inline constexpr uint8_t QOP_CACHE_KIND_W_TREE = 0xe5;
inline constexpr uint8_t QOP_CACHE_KIND_W_DATED = 0xe7;
/** Dated form of W (spec 3.2.1): six stack items, each dpath and epath 4 + 16 * 14 bytes, days per horizon step. */
inline constexpr size_t QOP_DATED_STACK_ITEMS = 6;
inline constexpr size_t QOP_DATED_HEIGHT = 14;
inline constexpr size_t QOP_DATED_PATH_SIZE = 4 + 16 * QOP_DATED_HEIGHT;
inline constexpr int64_t QOP_BLOCKS_PER_DAY = 144;
/** A dated spend may spend only coins created at least this many blocks below its horizon (spec 5). */
inline constexpr int64_t QOP_DATED_MATURITY = 100;
inline constexpr uint8_t QOP_CACHE_KIND_OPCODE = 0xbb;
inline constexpr uint8_t QOP_SIGHASH_TXWIDE = 0x04;
inline constexpr size_t QOP_W_SIG_SIZE = 266;
inline constexpr int64_t QOP_VALIDATION_WEIGHT_PER_CHECK = 315;
inline constexpr size_t TAPROOT_CONTROL_BASE_SIZE = 33;
inline constexpr size_t TAPROOT_CONTROL_NODE_SIZE = 32;
inline constexpr size_t TAPROOT_CONTROL_MAX_NODE_COUNT = 128;
inline constexpr size_t TAPROOT_CONTROL_MAX_SIZE = TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_MAX_NODE_COUNT;

extern const HashWriter HASHER_TAPSIGHASH; //!< Hasher with tag "TapSighash" pre-fed to it.
extern const HashWriter HASHER_TAPLEAF;    //!< Hasher with tag "TapLeaf" pre-fed to it.
extern const HashWriter HASHER_TAPBRANCH;  //!< Hasher with tag "TapBranch" pre-fed to it.

/** Data structure to cache SHA256 midstates for the ECDSA sighash calculations
 *  (bare, P2SH, P2WPKH, P2WSH). */
class SigHashCache
{
    /** For each sighash mode (ALL, SINGLE, NONE, ALL|ANYONE, SINGLE|ANYONE, NONE|ANYONE),
     *  optionally store a scriptCode which the hash is for, plus a midstate for the SHA256
     *  computation just before adding the hash_type itself. */
    std::optional<std::pair<CScript, HashWriter>> m_cache_entries[6];

    /** Given a hash_type, find which of the 6 cache entries is to be used. */
    int CacheIndex(int32_t hash_type) const noexcept;

public:
    /** Load into writer the SHA256 midstate if found in this cache. */
    [[nodiscard]] bool Load(int32_t hash_type, const CScript& script_code, HashWriter& writer) const noexcept;
    /** Store into this cache object the provided SHA256 midstate. */
    void Store(int32_t hash_type, const CScript& script_code, const HashWriter& writer) noexcept;
};

template <class T>
uint256 SignatureHash(const CScript& scriptCode, const T& txTo, unsigned int nIn, int32_t nHashType, const CAmount& amount, SigVersion sigversion, const PrecomputedTransactionData* cache = nullptr, SigHashCache* sighash_cache = nullptr);

class BaseSignatureChecker
{
public:
    virtual bool CheckECDSASignature(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const
    {
        return false;
    }

    virtual bool CheckSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* serror = nullptr) const
    {
        return false;
    }

    /** QOP (spec 3.1, 3.2, qop-scripts.md section 1): split the hash type off `sig` (a signature of `base` bytes, or base + 1 with a
     *  non-zero hash type) and compute the message it signs. Hash type 0x04 only with sigversion TAPROOT. */
    virtual bool QOPMessage(std::span<const unsigned char>& sig, size_t base, SigVersion sigversion, ScriptExecutionData& execdata, uint256& m) const
    {
        return false;
    }

    /** QOP signature cache: `digest` identifies a check (leaf or opcode, message, witness items, commitment) that passed. */
    virtual bool QOPCacheHit(const uint256& digest) const
    {
        return false;
    }

    virtual void QOPCacheStore(const uint256& digest) const {}

    /** QOP: record a fact, an open fact or a follower for the spent program (spec 5). */
    virtual bool QOPRecord(QOPRecordKind kind, std::span<const unsigned char> program) const
    {
        return false;
    }

    /** QOP: record a dated W spend of the spent program (spec 3.2.1, 5): its day and whether it is a 0x04 lead. */
    virtual bool QOPRecordDated(std::span<const unsigned char> program, uint64_t day, bool lead) const
    {
        return false;
    }

    virtual bool CheckLockTime(const CScriptNum& nLockTime) const
    {
         return false;
    }

    virtual bool CheckSequence(const CScriptNum& nSequence) const
    {
         return false;
    }

    virtual ~BaseSignatureChecker() = default;
};

/** Enum to specify what *TransactionSignatureChecker's behavior should be
 *  when dealing with missing transaction data.
 */
enum class MissingDataBehavior
{
    ASSERT_FAIL,  //!< Abort execution through assertion failure (for consensus code)
    FAIL,         //!< Just act as if the signature was invalid
};

template<typename T>
bool SignatureHashSchnorr(uint256& hash_out, ScriptExecutionData& execdata, const T& tx_to, uint32_t in_pos, uint8_t hash_type, SigVersion sigversion, const PrecomputedTransactionData& cache, MissingDataBehavior mdb);

template <class T>
class GenericTransactionSignatureChecker : public BaseSignatureChecker
{
private:
    const T* txTo;
    const MissingDataBehavior m_mdb;
    unsigned int nIn;
    const CAmount amount;
    const PrecomputedTransactionData* txdata;
    mutable SigHashCache m_sighash_cache;

protected:
    virtual bool VerifyECDSASignature(const std::vector<unsigned char>& vchSig, const CPubKey& vchPubKey, const uint256& sighash) const;
    virtual bool VerifySchnorrSignature(std::span<const unsigned char> sig, const XOnlyPubKey& pubkey, const uint256& sighash) const;

public:
    GenericTransactionSignatureChecker(const T* txToIn, unsigned int nInIn, const CAmount& amountIn, MissingDataBehavior mdb) : txTo(txToIn), m_mdb(mdb), nIn(nInIn), amount(amountIn), txdata(nullptr) {}
    GenericTransactionSignatureChecker(const T* txToIn, unsigned int nInIn, const CAmount& amountIn, const PrecomputedTransactionData& txdataIn, MissingDataBehavior mdb) : txTo(txToIn), m_mdb(mdb), nIn(nInIn), amount(amountIn), txdata(&txdataIn) {}
    bool CheckECDSASignature(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override;
    bool CheckSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* serror = nullptr) const override;
    bool CheckLockTime(const CScriptNum& nLockTime) const override;
    bool CheckSequence(const CScriptNum& nSequence) const override;
    bool QOPMessage(std::span<const unsigned char>& sig, size_t base, SigVersion sigversion, ScriptExecutionData& execdata, uint256& m) const override;
    bool QOPRecord(QOPRecordKind kind, std::span<const unsigned char> program) const override;
    bool QOPRecordDated(std::span<const unsigned char> program, uint64_t day, bool lead) const override;
};

using TransactionSignatureChecker = GenericTransactionSignatureChecker<CTransaction>;
using MutableTransactionSignatureChecker = GenericTransactionSignatureChecker<CMutableTransaction>;

class DeferringSignatureChecker : public BaseSignatureChecker
{
protected:
    const BaseSignatureChecker& m_checker;

public:
    DeferringSignatureChecker(const BaseSignatureChecker& checker) : m_checker(checker) {}

    bool CheckECDSASignature(const std::vector<unsigned char>& scriptSig, const std::vector<unsigned char>& vchPubKey, const CScript& scriptCode, SigVersion sigversion) const override
    {
        return m_checker.CheckECDSASignature(scriptSig, vchPubKey, scriptCode, sigversion);
    }

    bool CheckSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* serror = nullptr) const override
    {
        return m_checker.CheckSchnorrSignature(sig, pubkey, sigversion, execdata, serror);
    }

    bool CheckLockTime(const CScriptNum& nLockTime) const override
    {
        return m_checker.CheckLockTime(nLockTime);
    }
    bool CheckSequence(const CScriptNum& nSequence) const override
    {
        return m_checker.CheckSequence(nSequence);
    }
    bool QOPMessage(std::span<const unsigned char>& sig, size_t base, SigVersion sigversion, ScriptExecutionData& execdata, uint256& m) const override
    {
        return m_checker.QOPMessage(sig, base, sigversion, execdata, m);
    }
    bool QOPCacheHit(const uint256& digest) const override
    {
        return m_checker.QOPCacheHit(digest);
    }
    void QOPCacheStore(const uint256& digest) const override
    {
        m_checker.QOPCacheStore(digest);
    }
    bool QOPRecord(QOPRecordKind kind, std::span<const unsigned char> program) const override
    {
        return m_checker.QOPRecord(kind, program);
    }
    bool QOPRecordDated(std::span<const unsigned char> program, uint64_t day, bool lead) const override
    {
        return m_checker.QOPRecordDated(program, day, lead);
    }
};

/** Compute the BIP341 tapleaf hash from leaf version & script. */
uint256 ComputeTapleafHash(uint8_t leaf_version, std::span<const unsigned char> script);
/** QOP facts-and-followers rule (spec 5), checked once every input of the transaction has passed. */
bool QOPTxRuleOK(const PrecomputedTransactionData& txdata);
/** Outcome of the dated-spend rule: EARLY when the spend is below the horizon T of a dated input, HORIZON when a coin it spends
 *  was created above T - QOP_DATED_MATURITY. EARLY is reported first when both apply. */
enum class QOPDatedResult { OK, EARLY, HORIZON };
/** QOP dated-spend rule (spec 5), checked once every input has passed: the spend is at height `spend_height` (the height of the
 *  block, or of the next block for the mempool) or above the horizon T = b0 + 144 t of each dated input, and the spent coin of
 *  each dated input, and of each follower of a dated lead, was created at height T - QOP_DATED_MATURITY or below. `coin_heights`
 *  are those the coins view reported (the height a coin created in the block under validation has, or for an unconfirmed parent
 *  the MEMPOOL_HEIGHT marker); a marked coin counts as `spend_height`, the height of the block that would confirm it. b0 is the
 *  activation height of QOP. */
QOPDatedResult QOPDatedRuleOK(const PrecomputedTransactionData& txdata, int64_t b0, int64_t spend_height);
/** Policy (not consensus): whether a dated input, or a follower of a dated lead, spends a coin that is still unconfirmed. Such a
 *  transaction stays out of the mempool, since the block that confirms the parent may lie at or above the horizon. */
bool QOPDatedUnconfirmed(const PrecomputedTransactionData& txdata);
/** Whether the script checks of this transaction saw a dated spend. Such a transaction must not enter the script execution cache,
 *  which keys on the witness hash alone while the dated rule also depends on coin heights. */
bool QOPHasDated(const PrecomputedTransactionData& txdata);
/** Compute the BIP341 tapbranch hash from two branches.
  * Spans must be 32 bytes each. */
uint256 ComputeTapbranchHash(std::span<const unsigned char> a, std::span<const unsigned char> b);
/** Compute the BIP341 taproot script tree Merkle root from control block and leaf hash.
 *  Requires control block to have valid length (33 + k*32, with k in {0,1,..,128}). */
uint256 ComputeTaprootMerkleRoot(std::span<const unsigned char> control, const uint256& tapleaf_hash);

bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, script_verify_flags flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptExecutionData& execdata, ScriptError* error = nullptr);
bool EvalScript(std::vector<std::vector<unsigned char> >& stack, const CScript& script, script_verify_flags flags, const BaseSignatureChecker& checker, SigVersion sigversion, ScriptError* error = nullptr);
bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness* witness, script_verify_flags flags, const BaseSignatureChecker& checker, ScriptError* serror = nullptr);

size_t CountWitnessSigOps(const CScript& scriptSig, const CScript& scriptPubKey, const CScriptWitness& witness, script_verify_flags flags);

int FindAndDelete(CScript& script, const CScript& b);

const std::map<std::string, script_verify_flag_name>& ScriptFlagNamesToEnum();

std::vector<std::string> GetScriptFlagNames(script_verify_flags flags);

#endif // BITCOIN_SCRIPT_INTERPRETER_H
