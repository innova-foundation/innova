#include <vector>
#include "namecoin.h"
#include "coincontrol.h"
#include "script.h"
#include "wallet.h"
#include "innovarpc.h"
#include "idnsdescriptor.h"
#include "idnsrecord.h"

#include <openssl/hmac.h>

extern CWallet* pwalletMain;
extern std::map<uint256, CTransaction> mapTransactions;

#include <boost/xpressive/xpressive_dynamic.hpp>
#include <boost/lexical_cast.hpp>
#include <fstream>

using namespace std;
using namespace json_spirit;

template<typename T> void ConvertTo(Value& value, bool fAllowNull=false, int nDepth=0);

map<vector<unsigned char>, uint256> mapMyNames;
map<vector<unsigned char>, set<uint256> > mapNamePending; // for pending tx

extern uint256 SignatureHash(CScript scriptCode, const CTransaction& txTo, unsigned int nIn, int nHashType);

// forward decls
extern bool Solver(const CKeyStore& keystore, const CScript& scriptPubKey, uint256 hash, int nHashType, CScript& scriptSigRet, txnouttype& whichTypeRet);
extern bool VerifyScript(const CScript& scriptSig, const CScript& scriptPubKey, const CTransaction& txTo, unsigned int nIn, unsigned int flags, int nHashType);
extern std::string _(const char* psz);

class CNamecoinHooks : public CHooks
{
public:
    virtual bool CheckNameTxShape(const CTransaction& tx, int nMinedHeight,
                                  string& strReason);
    virtual bool CheckNameTxFee(const CTransaction& tx, int64_t nFees,
                                bool& fPaidNameFeeOut, string& strReason);
    virtual bool CheckNameTxInputs(const CTransaction& tx,
                                   const vector<CTxOut>& vPrevOut,
                                   const vector<CDiskTxPos>& vPrevPos,
                                   int nMinedHeight, string& strReason);
    virtual bool DisconnectInputs(const CTransaction& tx);
    virtual bool ConnectBlock(CTxDB& txdb, CBlockIndex* pindex);
    virtual bool ExtractAddress(const CScript& script, string& address);
    virtual void AddToPendingNames(const CTransaction& tx);
    virtual bool IsMine(const CTxOut& txout);
    virtual bool IsNameTx(int nVersion);
    virtual bool IsNameScript(CScript scr);
    virtual bool deletePendingName(const CTransaction& tx);
    virtual bool getNameValue(const string& name, string& value);
    virtual bool DumpToTextFile();
};

vector<unsigned char> vchFromValue(const Value& value) {
    string strName = value.get_str();
    unsigned char *strbeg = (unsigned char*)strName.c_str();
    return vector<unsigned char>(strbeg, strbeg + strName.size());
}

vector<unsigned char> vchFromString(const string &str) {
    unsigned char *strbeg = (unsigned char*)str.c_str();
    return vector<unsigned char>(strbeg, strbeg + str.size());
}

string stringFromVch(const vector<unsigned char> &vch) {
    string res;
    vector<unsigned char>::const_iterator vi = vch.begin();
    while (vi != vch.end()) {
        res += (char)(*vi);
        vi++;
    }
    return res;
}

string limitString(const string& inp, unsigned int size, string message = "")
{
    if (size == -1)
        return inp;

    string ret = inp;
    if (inp.size() > size)
    {
        ret.resize(size);
        ret += message;
    }

    return ret;
}

static const int64_t NAME_SECONDS_PER_DAY = 86400;

// Pre- and post-DAG spacing for the rental conversion. Compile-time constants, not
// GetTargetSpacingForHeight: regtest reassigns nTargetSpacing and expiry heights persist.
static void GetNameRentalSpacing(int64_t& nDagOut, int64_t& nPreOut, int64_t& nPostOut)
{
    extern bool fRegTest;
    nDagOut = FORK_HEIGHT_DAG;
    nPostOut = POST_DAG_TARGET_SPACING;
    // Regtest mines 1s blocks on both sides of its gate.
    nPreOut = fRegTest ? POST_DAG_TARGET_SPACING : PRE_DAG_TARGET_SPACING;
}

int64_t NameRentalBlocks(int64_t nStartHeight, int64_t nRentalDays)
{
    if (nRentalDays <= 0)
        return 0;
    // Clamp against the widest term any decodable name tx can carry, so a
    // malformed script cannot overflow the seconds product.
    if (nRentalDays > MAX_RENTAL_DAYS_PRE_V5)
        nRentalDays = MAX_RENTAL_DAYS_PRE_V5;
    if (nStartHeight < 0)
        nStartHeight = 0;

    int64_t nDag, nPre, nPost;
    GetNameRentalSpacing(nDag, nPre, nPost);

    const int64_t nSeconds = nRentalDays * NAME_SECONDS_PER_DAY;
    if (nStartHeight >= nDag)
        return nSeconds / nPost;

    const int64_t nPreBlocks = nDag - nStartHeight;
    const int64_t nPreSeconds = nPreBlocks * nPre;
    if (nSeconds <= nPreSeconds)
        return nSeconds / nPre;
    return nPreBlocks + (nSeconds - nPreSeconds) / nPost;
}

int64_t NameBlocksToSeconds(int64_t nFromHeight, int64_t nToHeight)
{
    if (nToHeight < nFromHeight)
        return -NameBlocksToSeconds(nToHeight, nFromHeight);

    int64_t nDag, nPre, nPost;
    GetNameRentalSpacing(nDag, nPre, nPost);

    int64_t nSeconds = 0;
    int64_t nAt = nFromHeight;
    if (nAt < nDag)
    {
        const int64_t nSpan = std::min(nToHeight, nDag) - nAt;
        nSeconds += nSpan * nPre;
        nAt += nSpan;
    }
    if (nToHeight > nAt)
        nSeconds += (nToHeight - nAt) * nPost;
    return nSeconds;
}

// Calculate at which block will expire.
bool TrimNameHistory(CNameRecord& nameRec)
{
    if (nameRec.vtxPos.size() <= NAMEINDEX_CHAIN_SIZE)
        return true;
    // Cut at the newest registration at or before the excess, so the front stays a
    // name_new and the one preceding the tail registration survives for disconnect.
    const int d = nameRec.vtxPos.size() - NAMEINDEX_CHAIN_SIZE;
    int k = 0;
    for (int i = d; i > 0; --i)
    {
        if (nameRec.vtxPos[i].op == OP_NAME_NEW)
        {
            k = i;
            break;
        }
    }
    if (k == 0)
        return true;
    if (nameRec.nLastActiveChainIndex < k)
        return false;
    nameRec.vtxPos.erase(nameRec.vtxPos.begin(), nameRec.vtxPos.begin() + k);
    nameRec.nLastActiveChainIndex -= k;
    return true;
}

bool CalculateExpiresAt(CNameRecord& nameRec)
{
    if (nameRec.deleted())
    {
        nameRec.nExpiresAt = 0;
        return true;
    }

    if (nameRec.vtxPos.empty() || nameRec.nLastActiveChainIndex < 0 ||
        (size_t)nameRec.nLastActiveChainIndex >= nameRec.vtxPos.size())
        return error("CalculateExpiresAt() : record has no active rental chain");

    // Each rental extends the running expiry, and is converted from the height
    // it starts extending from, so a term that spans the DAG gate gets the
    // pre-gate part at 15s and the remainder at 1s.
    int64_t nExpires = nameRec.vtxPos[nameRec.nLastActiveChainIndex].nHeight;
    for(unsigned int i = nameRec.nLastActiveChainIndex; i < nameRec.vtxPos.size(); i++)
    {
        CTransaction tx;
        if (!tx.ReadFromDisk(nameRec.vtxPos[i].txPos))
            return error("CalculateExpiresAt() : could not read tx from disk");

        NameTxInfo nti;
        if (!DecodeNameTx(tx, nti, false))
            return error("CalculateExpiresAt() : %s is not namecoin tx, this should never happen", tx.GetHash().GetHex().c_str());

        nExpires += NameRentalBlocks(nExpires, nti.nRentalDays);
        if (nExpires >= INT_MAX)
        {
            nExpires = INT_MAX;
            break;
        }
    }

    nameRec.nExpiresAt = (int)nExpires;

    return true;
}

// The IDNS reset is a chain event at its height: a name registered before the reset
// height counts as expired only once the chain has reached that height.
bool NameResetExpired(const CNameRecord& nameRec, int nAtHeight)
{
    const int nReset = FORK_HEIGHT_IDNS_RESET;
    if (nReset <= 0 || nAtHeight < nReset || nameRec.vtxPos.empty())
        return false;
    if (nameRec.nLastActiveChainIndex < 0 ||
        (size_t)nameRec.nLastActiveChainIndex >= nameRec.vtxPos.size())
        return false;
    return nameRec.vtxPos[nameRec.nLastActiveChainIndex].nHeight < nReset;
}

// A term whose registration sits below the reset height is cut short there, so
// any part of it past the reset is paid for and never delivered. Reports the
// blocks that would be lost so the wallet can refuse before spending the fee.
bool NameTermWipedByIDNSReset(int64_t nRegistrationHeight, int64_t nExpiresAt,
                              int& nResetOut, int64_t& nBlocksLostOut)
{
    nResetOut = FORK_HEIGHT_IDNS_RESET;
    nBlocksLostOut = 0;
    if (nResetOut <= 0 || nRegistrationHeight >= nResetOut ||
        nExpiresAt <= nResetOut)
        return false;
    nBlocksLostOut = nExpiresAt - nResetOut;
    return true;
}

// Registration height of the term a name_update would extend. The reset keys
// off the active chain's first entry, not off the update itself.
static bool NameRegistrationHeight(const CNameRecord& nameRec, int64_t& nHeightOut)
{
    if (nameRec.vtxPos.empty() || nameRec.nLastActiveChainIndex < 0 ||
        (size_t)nameRec.nLastActiveChainIndex >= nameRec.vtxPos.size())
        return false;
    nHeightOut = nameRec.vtxPos[nameRec.nLastActiveChainIndex].nHeight;
    return true;
}

static bool RefuseNameTermWipedByIDNSReset(int64_t nRegistrationHeight,
                                           int64_t nExpiresAt,
                                           NameTxReturn& ret)
{
    int nReset = 0;
    int64_t nBlocksLost = 0;
    if (!NameTermWipedByIDNSReset(nRegistrationHeight, nExpiresAt, nReset,
                                  nBlocksLost))
        return false;
    if (GetBoolArg("-allowwipednames", false))
    {
        printf("name op: term runs to height %" PRId64 " but the IDNS reset at "
               "height %d expires it; %" PRId64 " blocks of the term are lost "
               "(-allowwipednames)\n",
               nExpiresAt, nReset, nBlocksLost);
        return false;
    }
    ret.err_code = RPC_INVALID_PARAMETER;
    ret.err_msg = strprintf(
        "the IDNS reset at height %d expires every name registered before it. "
        "This term would run to height %" PRId64 ", so %" PRId64 " blocks of it "
        "would be wiped. Shorten <days> so the term ends by height %d, wait "
        "until the chain passes it, or start with -allowwipednames to accept "
        "the loss.",
        nReset, nExpiresAt, nBlocksLost, nReset);
    return true;
}

// Tests if name is active. You can optionaly specify at which height it is/was active.
bool NameActive(CNameDB& dbName, const vector<unsigned char> &vchName, int currentBlockHeight = -1)
{
    CNameRecord nameRec;
    if (!dbName.ReadName(vchName, nameRec))
        return false;

    if (currentBlockHeight < 0)
    {
        if (!pindexBest)
            return false;
        currentBlockHeight = pindexBest->nHeight;
    }

    if (nameRec.deleted()) // last name op was name_delete
        return false;

    if (NameResetExpired(nameRec, currentBlockHeight))
        return false;

    return currentBlockHeight <= nameRec.nExpiresAt;
}

bool NameActive(const vector<unsigned char> &vchName, int currentBlockHeight = -1)
{
    CNameDB dbName("r");
    return NameActive(dbName, vchName, currentBlockHeight);
}

// Returns minimum name operation fee rounded down to cents. Should be used during|before transaction creation.
// If you wish to calculate if fee is enough - use IsNameFeeEnough() function.
// Generaly:  GetNameOpFee() > IsNameFeeEnough().
int64_t GetNameOpFee(const CBlockIndex* pindexBlock, const int nRentalDays, int op, const vector<unsigned char> &vchName, const vector<unsigned char> &vchValue)
{
    if (op == OP_NAME_DELETE)
        return MIN_NAME_FEE;

    const CBlockIndex* lastPoW = GetLastBlockIndex(pindexBlock, false);

    int64_t txMinFee = nRentalDays * lastPoW->nMint / (365 * 100); // 1% PoW per 365 days

    if (op == OP_NAME_NEW)
        txMinFee += lastPoW->nMint; // +10% PoW per operation itself
        //printf('TX FEE: %s', txMinFee);

    txMinFee = sqrt(txMinFee / CENT) * CENT; // square root is taken of the number of cents.
    txMinFee += (int)((vchName.size() + vchValue.size()) / 128) * CENT; // 1 cent per 128 bytes

    // Round up to CENT
    txMinFee += CENT - 1;
    txMinFee = (txMinFee / CENT) * CENT;

    // Fee should be at least MIN_TX_FEE
    txMinFee = max(txMinFee, MIN_NAME_FEE); //100000000 = 1.0 INN

    return txMinFee;
}

CAmount GetNameOpFee2(const CBlockIndex* pindexBlock, const int nRentalDays, int op, const vector<unsigned char> &vchName, const vector<unsigned char> &vchValue)
{
    if (op == OP_NAME_DELETE)
        return MIN_NAME_FEE;

    const CBlockIndex* lastPoW = GetLastBlockIndex(pindexBlock, false);

    CAmount txMinFee = nRentalDays * lastPoW->nMint / (365 * 100); // 1% PoW per 365 days

    if (op == OP_NAME_NEW)
        txMinFee += lastPoW->nMint; // +1% PoW per operation itself

    txMinFee = sqrt(txMinFee / CENT) * CENT; // square root is taken of the number of cents.
    txMinFee += (int)((vchName.size() + vchValue.size()) / 128) * CENT; // 1 cent per 128 bytes

    // Round up to CENT
    txMinFee += CENT - 1;
    txMinFee = (txMinFee / CENT) * CENT;

    // Fee should be at least MIN_NAME_FEE
    txMinFee = max(txMinFee, MIN_NAME_FEE);

    return txMinFee;
}

int nRegtestIDNSCommitHeight = PRIVACY_VNEXT_HEIGHT_UNSET;

int GetNameCommitMinDepth()
{
    return fRegTest ? 3 : 60;
}

int GetNameCommitWindow()
{
    return fRegTest ? 40 : 43200;
}

uint256 NameCommitment(const vector<unsigned char>& vchName,
                       const vector<unsigned char>& vchSalt,
                       const CScript& scriptOwner)
{
    static const char TAG[] = "innova-idns-commit";
    CDataStream ss(SER_GETHASH, 0);
    ss.write(TAG, sizeof(TAG) - 1);
    ss << vchName << vchSalt << std::vector<unsigned char>(scriptOwner.begin(), scriptOwner.end());
    return Hash(ss.begin(), ss.end());
}

static const char NAME_REVEAL_TAG[] = "idnsreveal";

CScript NameRevealSaltScript(const vector<unsigned char>& vchSalt)
{
    return CScript() << OP_RETURN
                     << vector<unsigned char>(NAME_REVEAL_TAG, NAME_REVEAL_TAG + sizeof(NAME_REVEAL_TAG) - 1)
                     << vchSalt;
}

bool GetNameRevealSalt(const CTransaction& tx, vector<unsigned char>& vchSaltOut)
{
    const vector<unsigned char> vchTag(NAME_REVEAL_TAG, NAME_REVEAL_TAG + sizeof(NAME_REVEAL_TAG) - 1);
    bool fFound = false;
    for (unsigned int i = 0; i < tx.vout.size(); i++)
    {
        const CScript& script = tx.vout[i].scriptPubKey;
        CScript::const_iterator pc = script.begin();
        opcodetype opcode;
        vector<unsigned char> vchTagIn, vchSalt;
        if (!script.GetOp(pc, opcode) || opcode != OP_RETURN)
            continue;
        if (!script.GetOp(pc, opcode, vchTagIn) || vchTagIn != vchTag)
            continue;
        if (!script.GetOp(pc, opcode, vchSalt) || vchSalt.size() != NAME_COMMIT_SALT_LEN || pc != script.end())
            return false;
        if (fFound)
            return false;
        vchSaltOut = vchSalt;
        fFound = true;
    }
    return fFound;
}

bool GetNameOwnerScript(const CScript& scriptName, CScript& scriptOwnerOut)
{
    NameTxInfo nti;
    CScript::const_iterator pc = scriptName.begin();
    if (!DecodeNameScript(scriptName, nti, pc, false, false))
        return false;
    scriptOwnerOut = CScript(pc, scriptName.end());
    return !scriptOwnerOut.empty();
}

bool DecodeNameCommitTx(const CTransaction& tx, uint256& hashCommitOut, int& nOutOut)
{
    if (tx.nVersion != NAMECOIN_TX_VERSION)
        return false;
    bool fFound = false;
    for (unsigned int i = 0; i < tx.vout.size(); i++)
    {
        NameTxInfo nti;
        if (!DecodeNameScript(tx.vout[i].scriptPubKey, nti, false, false) || nti.op != OP_NAME_COMMIT)
            continue;
        if (fFound)
            return false;
        hashCommitOut = uint256(nti.vchName);
        nOutOut = i;
        fFound = true;
    }
    return fFound;
}

size_t NamePremiumLength(const vector<unsigned char>& vchName)
{
    size_t nColon = 0;
    while (nColon < vchName.size() && nColon <= 16 && vchName[nColon] != ':')
        nColon++;
    if (nColon > 0 && nColon <= 16 && nColon < vchName.size())
        return vchName.size() - nColon - 1;
    return vchName.size();
}

int64_t GetNamePremium(const vector<unsigned char>& vchName)
{
    const size_t n = NamePremiumLength(vchName);
    if (n <= 2) return 500 * COIN;
    if (n == 3) return 100 * COIN;
    if (n == 4) return 20 * COIN;
    if (n == 5) return 5 * COIN;
    return 0;
}

// Height of the block at pos on the chain through pindexFrom, at most nMaxBack below it.
static bool FindNameCommitHeight(const CBlockIndex* pindexFrom, const CDiskTxPos& pos,
                                 int nMaxBack, int& nHeightOut)
{
    for (const CBlockIndex* p = pindexFrom; p && nMaxBack >= 0; p = p->pprev, nMaxBack--)
    {
        if (p->nFile == pos.nFile && p->nBlockPos == pos.nBlockPos)
        {
            nHeightOut = p->nHeight;
            return true;
        }
    }
    return false;
}

// The reveal rule for a name_new mined at nHeight on top of pindexPrev.
static bool CheckNameReveal(const CTransaction& tx, const NameTxInfo& nti,
                            bool fFoundPrev, const NameTxInfo& prevNti,
                            const CDiskTxPos& posCommit,
                            const CBlockIndex* pindexPrev, int nHeight,
                            string& strReason)
{
    if (!fFoundPrev || prevNti.op != OP_NAME_COMMIT)
    {
        strReason = "name_new does not spend a name commit";
        return false;
    }
    vector<unsigned char> vchSalt;
    if (!GetNameRevealSalt(tx, vchSalt))
    {
        strReason = "name_new carries no reveal salt";
        return false;
    }
    CScript scriptOwner;
    if (nti.nOut < 0 || nti.nOut >= (int)tx.vout.size() ||
        !GetNameOwnerScript(tx.vout[nti.nOut].scriptPubKey, scriptOwner))
    {
        strReason = "name_new has no owner script";
        return false;
    }
    if (prevNti.vchName.size() != 32 ||
        NameCommitment(nti.vchName, vchSalt, scriptOwner) != uint256(prevNti.vchName))
    {
        strReason = "name_new does not open its commit";
        return false;
    }
    if (posCommit.IsNull())
    {
        strReason = "name commit is unconfirmed";
        return false;
    }
    int nCommitHeight = -1;
    if (!FindNameCommitHeight(pindexPrev, posCommit, GetNameCommitWindow(), nCommitHeight))
    {
        strReason = "name commit is not within the reveal window on this chain";
        return false;
    }
    const int nDepth = nHeight - nCommitHeight;
    if (nDepth < GetNameCommitMinDepth())
    {
        strReason = strprintf("name commit has depth %d, needs %d", nDepth, GetNameCommitMinDepth());
        return false;
    }
    if (nDepth > GetNameCommitWindow())
    {
        strReason = "name commit is older than the reveal window";
        return false;
    }
    return true;
}

// The single name-script input of tx; commit inputs count only from F.
static bool FindPrevNameInput(const vector<CTxOut>& vPrevOut, int nHeight,
                              bool& fFoundOut, int& nInputOut, NameTxInfo& prevOut)
{
    fFoundOut = false;
    nInputOut = 0;
    for (unsigned int i = 0; i < vPrevOut.size(); i++)
    {
        NameTxInfo prev;
        if (!DecodeNameScript(vPrevOut[i].scriptPubKey, prev))
            continue;
        if (prev.op == OP_NAME_COMMIT && !IsIDNSCommitActive(nHeight))
            continue;
        if (fFoundOut)
            return false;
        fFoundOut = true;
        nInputOut = i;
        prevOut = prev;
    }
    return true;
}

bool RemoveNameScriptPrefix(const CScript& scriptIn, CScript& scriptOut)
{
    NameTxInfo nti;
    CScript::const_iterator pc = scriptIn.begin();

    if (!DecodeNameScript(scriptIn, nti, pc))
        return false;

    scriptOut = CScript(pc, scriptIn.end());
    return true;
}

// bool SignNameSignature(const CTransaction& txFrom, CTransaction& txTo, unsigned int nIn, int nHashType, CScript scriptPrereq=CScript())
// {
//     assert(nIn < txTo.vin.size());
//     CTxIn& txin = txTo.vin[nIn];
//     assert(txin.prevout.n < txFrom.vout.size());
//     const CTxOut& txout = txFrom.vout[txin.prevout.n];

//     // Leave out the signature from the hash, since a signature can't sign itself.
//     // The checksig op will also drop the signatures from its hash.

//     CScript scriptPubKey;
//     if (!RemoveNameScriptPrefix(txout.scriptPubKey, scriptPubKey))
//         return error("SignNameSignature(): failed to remove name script prefix");

//     uint256 hash = SignatureHash(scriptPrereq + txout.scriptPubKey, txTo, nIn, nHashType);

//     txnouttype whichType;
//     if (!Solver(*pwalletMain, scriptPubKey, hash, nHashType, txin.scriptSig, whichType))
//         return false;

//     txin.scriptSig = scriptPrereq + txin.scriptSig;

//     // Test solution
//     if (scriptPrereq.empty())
//         if (!VerifyScript(txin.scriptSig, txout.scriptPubKey, txTo, nIn, STANDARD_SCRIPT_VERIFY_FLAGS, 0))
//             return false;

//     return true;
// }

bool SignNameSignatureINN(const CKeyStore& keystore, const CTransaction& txFrom, CTransaction& txTo, unsigned int nIn, int nHashType)
{
    if (nIn >= txTo.vin.size())
        return false;
    CTxIn& txin = txTo.vin[nIn];
    if (txin.prevout.n >= txFrom.vout.size())
        return false;
    const CTxOut& txout = txFrom.vout[txin.prevout.n];

    // Leave out the signature from the hash, since a signature can't sign itself.
    // The checksig op will also drop the signatures from its hash.

    uint256 hash = SignatureHash(txout.scriptPubKey, txTo, nIn, nHashType);

    CScript scriptPubKey;
    if (!RemoveNameScriptPrefix(txout.scriptPubKey, scriptPubKey))
        return error("SignNameSignatureINN(): failed to remove name script prefix");

    txnouttype whichType;
    if (!Solver(keystore, scriptPubKey, hash, nHashType, txin.scriptSig, whichType))
        return false;

    // Test solution
    // return VerifyScript(txin.scriptSig, txout.scriptPubKey, STANDARD_SCRIPT_VERIFY_FLAGS, MutableTransactionSignatureChecker(&txTo, nIn), NULL, txTo.nVersion == NAMECOIN_TX_VERSION);
    //!VerifyScript(txin.scriptSig, txout.scriptPubKey, txTo, nIn, STANDARD_SCRIPT_VERIFY_FLAGS, 0))
    return VerifyScript(txin.scriptSig, txout.scriptPubKey, txTo, nIn, STANDARD_SCRIPT_VERIFY_FLAGS, 0);
}


// bool SignNameSignature(const CKeyStore& keystore, const CTransaction& txFrom, CTransaction& txTo, unsigned int nIn, int nHashType)
// {
//     assert(nIn < txTo.vin.size());
//     CTxIn& txin = txTo.vin[nIn];
//     assert(txin.prevout.n < txFrom.vout.size());
//     const CTxOut& txout = txFrom.vout[txin.prevout.n];

//     // Leave out the signature from the hash, since a signature can't sign itself.
//     // The checksig op will also drop the signatures from its hash.

//     uint256 hash = SignatureHash(txout.scriptPubKey, txTo, nIn, nHashType);

//     CScript scriptPubKey;
//     if (!RemoveNameScriptPrefix(txout.scriptPubKey, scriptPubKey))
//         return error("SignNameSignature(): failed to remove name script prefix");

//     txnouttype whichType;
//     if (!Solver(keystore, scriptPubKey, hash, nHashType, txin.scriptSig, whichType))
//         return false;

//     // Test solution
//     return VerifyScript(txin.scriptSig, txout.scriptPubKey, STANDARD_SCRIPT_VERIFY_FLAGS, MutableTransactionSignatureChecker(&txTo, nIn), NULL, txTo.nVersion == NAMECOIN_TX_VERSION);
// }

// Just like CreateTransaction, but with addition of having 1 input already addded.
bool CreateTransactionWithInputTx(const vector<pair<CScript, int64_t> >& vecSend, CWalletTx& wtxIn, int nTxOut, CWalletTx& wtxNew, CReserveKey& reservekey, int64_t& nFeeRet, string& strFailReason, int32_t& nChangePos, const CCoinControl* coinControl, const CScript* scriptChangeOverride)
{
    int64_t nValue = 0;
    for (const PAIRTYPE(CScript, int64_t)& s : vecSend)
    {
        if (nValue < 0)
        {
            strFailReason = _("Transaction amounts must be positive");
            return false;
        }
        nValue += s.second;
    }
    if (vecSend.empty() || nValue < 0)
    {
        strFailReason = _("Transaction amounts must be positive");
        return false;
    }

    wtxNew.BindWallet(pwalletMain);

    {
        CTxDB txdb("r");
        LOCK2(cs_main, pwalletMain->cs_wallet);
        {
            nFeeRet = nTransactionFee;
            while (true)
            {
                // wtxNew.vin.clear();
                // wtxNew.vout.clear();
                // wtxNew.fFromMe = true;

                // int64_t nTotalValue = nValue + nFeeRet;
                // double dPriority = 0;

                // // vouts to the payees
                // BOOST_FOREACH(const PAIRTYPE(CScript, int64)& s, vecSend)
                //     wtxNew.vout.push_back(CTxOut(s.second, s.first));
                wtxNew.vin.clear();
                wtxNew.vout.clear();
                wtxNew.fFromMe = true;

                int64_t nTotalValue = nValue + nFeeRet;
                double dPriority = 0;

                int64_t nWtxinCredit = wtxIn.vout[nTxOut].nValue;

                // vouts to the payees with UTXO splitter - I n n o v a
                if(coinControl && !coinControl->fSplitBlock)
                {
                    for (const PAIRTYPE(CScript, int64_t)& s : vecSend)
                    {
                        wtxNew.vout.push_back(CTxOut(s.second, s.first));
                    }
                }
                else //UTXO Splitter Transaction
                {
                    int nSplitBlock;
                    if(coinControl)
                        nSplitBlock = coinControl->nSplitBlock;
                    else
                        nSplitBlock = 1;

                    for (const PAIRTYPE(CScript, int64_t)& s : vecSend)
                    {
                        for(int i = 0; i < nSplitBlock; i++)
                        {
                            if(i == nSplitBlock - 1)
                            {
                                uint64_t nRemainder = s.second % nSplitBlock;
                                wtxNew.vout.push_back(CTxOut((s.second / nSplitBlock) + nRemainder, s.first));
                            }
                            else
                                wtxNew.vout.push_back(CTxOut(s.second / nSplitBlock, s.first));
                        }
                    }
                }

                // Choose coins to use
                set<pair<const CWalletTx*,unsigned int> > setCoins;

                int64_t nValueIn = 0;

                if (nTotalValue - nWtxinCredit > 0)
                    if (!pwalletMain->SelectCoins2(nTotalValue - nWtxinCredit, wtxNew.nTime, setCoins, nValueIn, coinControl))
                        return false;

                vector<pair<const CWalletTx*, unsigned int> > vecCoins(setCoins.begin(), setCoins.end());

                for (PAIRTYPE(const CWalletTx*, unsigned int) pcoin : setCoins)
                {
                    //Fix priority calculation in CreateTransaction
                    //Make this projection of priority in 1 block match the
                    //calculation in the low priority reject code.
                    int64_t nCredit = pcoin.first->vout[pcoin.second].nValue;
                    //But mempool inputs might still be in the mempool, so their age stays 0
                    int age = pcoin.first->GetDepthInMainChain();
                    if (age != 0)
                        age += 1;
                    //dPriority += (double)nCredit * pcoin.first->GetDepthInMainChain();
                    dPriority += (double)nCredit * age;
                }

                // Input tx always at first position
                vecCoins.insert(vecCoins.begin(), make_pair(&wtxIn, nTxOut));

                nValueIn += nWtxinCredit;
                dPriority += (double)nWtxinCredit * wtxIn.GetDepthInMainChain();

                int64_t nChange = nValueIn - nValue - nFeeRet;
                // if sub-cent change is required, the fee must be raised to at least MIN_TX_FEE
                // or until nChange becomes zero
                // NOTE: this depends on the exact behaviour of GetMinFee
                if (nFeeRet < MIN_TX_FEE && nChange > 0 && nChange < CENT)
                {
                    int64_t nMoveToFee = min(nChange, MIN_TX_FEE - nFeeRet);
                    nChange -= nMoveToFee;
                    nFeeRet += nMoveToFee;
                }

                if (nChange > 0)
                {
                    CScript scriptChange;

                    if (scriptChangeOverride && !scriptChangeOverride->empty())
                    {
                        scriptChange = *scriptChangeOverride;
                    }
                    // coin control: send change to custom address
                    else if (coinControl && !boost::get<CNoDestination>(&coinControl->destChange))
                    {
                        if (ScriptMatchesAnyInput(pwalletMain, GetScriptForDestination(coinControl->destChange), setCoins))
                        {
                            strFailReason = _("Change address must not be the address of a spent input");
                            return false;
                        }
                        scriptChange.SetDestination(coinControl->destChange);
                    }

                    // no coin control: send change to newly generated address
                    else
                    {
                        // Note: We use a new key here to keep it from being obvious which side is the change.
                        //  The drawback is that by not reusing a previous key, the change may be lost if a
                        //  backup is restored, if the backup doesn't have the new private key for the change.
                        //  If we reused the old key, it would be possible to add code to look for and
                        //  rediscover unknown transactions that were written with keys of ours to recover
                        //  post-backup change.

                        // Reserve a new key pair from key pool
                        CPubKey vchPubKey;
                        if (!reservekey.GetReservedKey(vchPubKey))
                            return false;

                        scriptChange.SetDestination(vchPubKey.GetID());
                    }

                    // Insert change txn at random position:
                    vector<CTxOut>::iterator position = wtxNew.vout.begin()+GetRandInt(wtxNew.vout.size() + 1);

                    // -- don't put change output between value and narration outputs
                    if (position > wtxNew.vout.begin() && position < wtxNew.vout.end())
                    {
                        while (position > wtxNew.vout.begin())
                        {
                            if (position->nValue != 0)
                                break;
                            position--;
                        };
                    };
                    wtxNew.vout.insert(position, CTxOut(nChange, scriptChange));
                    nChangePos = std::distance(wtxNew.vout.begin(), position);
                }
                else
                    reservekey.ReturnKey();

                // Fill vin
                for (PAIRTYPE(const CWalletTx*,unsigned int)& coin : vecCoins)
                    wtxNew.vin.push_back(CTxIn(coin.first->GetHash(),coin.second));

                // Sign
                int nIn = 0;
                for (PAIRTYPE(const CWalletTx*, unsigned int)& coin : vecCoins)
                {
                    if (coin.first == &wtxIn && coin.second == nTxOut)
                    {
                        if (!SignNameSignatureINN(*pwalletMain, *coin.first, wtxNew, nIn++))
                        {
                            strFailReason = _("Signing name input failed");
                            return false;
                        }
                    } else {
                        if (!SignSignature(*pwalletMain, *coin.first, wtxNew, nIn++))
                        {
                            strFailReason = _("Signing transaction failed");
                            return false;
                        }
                    }
                }

                // Limit size
                unsigned int nBytes = ::GetSerializeSize(*(CTransaction*)&wtxNew, SER_NETWORK, PROTOCOL_VERSION);
                if (nBytes >= MAX_BLOCK_SIZE_GEN/5)
                {
                    strFailReason = _("Transaction too large");
                    return false;
                }
                dPriority /= nBytes;

                // Check that enough fee is included
                int64_t nPayFee = nTransactionFee * (1 + (int64_t)nBytes / 1000);
                int64_t nMinFee = wtxNew.GetMinFee(1, GMF_SEND, nBytes);

                if (nFeeRet < max(nPayFee, nMinFee))
                {
                    nFeeRet = max(nPayFee, nMinFee);
                    printf("CreateTransactionWithInputTx: re-iterating (nFreeRet = %s)\n", FormatMoney(nFeeRet).c_str());
                    continue;
                }

                // Fill vtxPrev by copying from previous transactions vtxPrev
                wtxNew.AddSupportingTransactions(txdb);
                wtxNew.fTimeReceivedIsTxTime = true;

                break;
            }
        }
    }
    return true;
}

// nTxOut is the output from wtxIn that we should grab
// requires cs_main lock
string SendMoneyWithInputTx(CScript scriptPubKey, int64_t nValue, int64_t nNetFee, CWalletTx& wtxIn, CWalletTx& wtxNew)
{
    if (fWalletUnlockStakingOnly)
    {
        string strError = _("Error: Wallet unlocked for block minting only, unable to create transaction.");
        printf("SendMoneyWithInputTx(): %s", strError.c_str());
        return strError;
    }

    int nTxOut = IndexOfNameOutput(wtxIn);
    CReserveKey reservekey(pwalletMain);
    int64_t nFeeRequired;
    vector< pair<CScript, int64_t> > vecSend;
    vecSend.push_back(make_pair(scriptPubKey, nValue));

    if (nNetFee)
    {
        CScript scriptFee;
        scriptFee << OP_RETURN;
        vecSend.push_back(make_pair(scriptFee, nNetFee));
    }

    string failReason;
    int nChangePos;
    if (!CreateTransactionWithInputTx(vecSend, wtxIn, nTxOut, wtxNew, reservekey, nFeeRequired, failReason, nChangePos, nullptr, NULL))
    {
        string strError;
        if (nValue + nFeeRequired > pwalletMain->GetBalance())
            strError = strprintf(_("Error: This transaction requires a transaction fee of at least %s because of its amount, complexity, or use of recently received funds "), FormatMoney(nFeeRequired).c_str());
        else
            strError = _("Error: Transaction creation failed  ");
        printf("SendMoneyWithInputTx(): %s", strError.c_str());
        return strError;
    }

    if (!pwalletMain->CommitTransaction(wtxNew, reservekey))
        return _("SendMoneyWithInputTx(): The transaction was rejected.  This might happen if some of the coins in your wallet were already spent, such as if you used a copy of wallet.dat and coins were spent in the copy but not marked as spent here.");

    return "";
}

// scans innovanamesindex.dat and return names with their last CNameIndex
bool CNameDB::ScanNames(
        const vector<unsigned char>& vchName,
        unsigned int nMax,
        vector<
            pair<
                vector<unsigned char>,
                pair<CNameIndex, int>
            >
        >& nameScan)
{
    Dbc* pcursor = GetCursor();
    if (!pcursor)
        return false;

    unsigned int fFlags = DB_SET_RANGE;
    while (true)
    {
        // Read next record
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        if (fFlags == DB_SET_RANGE)
            ssKey << make_pair(string("namei"), vchName);
        CDataStream ssValue(SER_DISK, CLIENT_VERSION);
        int ret = ReadAtCursor(pcursor, ssKey, ssValue, fFlags);
        fFlags = DB_NEXT;
        if (ret == DB_NOTFOUND)
            break;
        else if (ret != 0)
        {
            pcursor->close();
            return false;
        }

        // Unserialize
        string strType;
        ssKey >> strType;
        if (strType == "namei")
        {
            vector<unsigned char> vchName;
            ssKey >> vchName;
            CNameRecord val;
            ssValue >> val;
            if (val.deleted() || val.vtxPos.empty())
                continue;
            nameScan.push_back(make_pair(vchName, make_pair(val.vtxPos.back(), val.nExpiresAt)));
        }

        if (nameScan.size() >= nMax)
            break;
    }
    pcursor->close();
    return true;
}

CHooks* InitHook()
{
    return new CNamecoinHooks();
}

// A name op's fee is enough if it covers the rate at any of the last 10 PoW
// blocks, which absorbs the rate drifting between broadcast and mining.
bool NameFeeCovers(const CBlockIndex* pindexBlock, const NameTxInfo& nti,
                   int64_t txFee, int64_t nPremium)
{
    if (nPremium > 0)
    {
        if (txFee < nPremium)
            return false;
        txFee -= nPremium;
    }
    const CBlockIndex* lastPoW = GetLastBlockIndex(pindexBlock, false);
    for (int i = 1; i <= 10 && lastPoW; i++)
    {
        if (txFee >= GetNameOpFee(lastPoW, nti.nRentalDays, nti.op,
                                  nti.vchName, nti.vchValue))
            return true;
        lastPoW = lastPoW->pprev ? GetLastBlockIndex(lastPoW->pprev, false)
                                 : NULL;
    }
    return false;
}

// version for connectInputs. Used when accepting blocks.
bool IsNameFeeEnough(CTxDB& txdb, const CTransaction& tx,
                     const NameTxInfo& nti,
                     const CBlockIndex* pindexBlock,
                     const map<uint256, CTxIndex>& mapTestPool,
                     bool fBlock, bool fMiner,
                     bool* pfLocalError = NULL)
{
    if (pfLocalError)
        *pfLocalError = false;

    // get tx fee
    // Note: if fBlock and fMiner equal false then FetchInputs will search mempool
    int64_t txFee;
    MapPrevTx mapInputs;
    bool fInvalid = false;
    if (!const_cast<CTransaction&>(tx).FetchInputs(
            txdb, mapTestPool, fBlock, fMiner, mapInputs, fInvalid))
    {
        if (pfLocalError && !fInvalid)
            *pfLocalError = true;
        return false;
    }
    txFee = tx.GetValueIn(mapInputs) - tx.GetValueOut();

    const int64_t nPremium = nti.op == OP_NAME_NEW && IsIDNSCommitActive(pindexBlock->nHeight)
                                 ? GetNamePremium(nti.vchName) : 0;
    return NameFeeCovers(pindexBlock, nti, txFee, nPremium);
}

// Relay/production policy, input-independent half: does this tx carry a name operation
// connect would index at nMinedHeight? Fee and name-DB rules are checked elsewhere.
bool CNamecoinHooks::CheckNameTxShape(const CTransaction& tx, int nMinedHeight,
                                      string& strReason)
{
    strReason.clear();
    if (tx.nVersion != NAMECOIN_TX_VERSION)
    {
        strReason = "not a name transaction";
        return false;
    }

    NameTxInfo nti;
    if (!DecodeNameTx(tx, nti))
    {
        uint256 hashCommit;
        int nCommitOut = -1;
        if (IsIDNSCommitActive(nMinedHeight) && DecodeNameCommitTx(tx, hashCommit, nCommitOut))
            return true;
        strReason = "name script does not decode";
        return false;
    }

    if (nti.op != OP_NAME_NEW && nti.op != OP_NAME_UPDATE &&
        nti.op != OP_NAME_DELETE)
    {
        strReason = "unknown name operation";
        return false;
    }

    if (nti.nRentalDays > GetMaxRentalDays(nMinedHeight))
    {
        strReason = strprintf("rental term %d exceeds the %d-day bound at height %d",
                              nti.nRentalDays, GetMaxRentalDays(nMinedHeight),
                              nMinedHeight);
        return false;
    }

    return true;
}

bool CheckNameTxPos(const vector<CNameIndex> &vtxPos, const CDiskTxPos& txPos);

// Relay/production policy: from F a name_new must reveal a matured commit.
bool CNamecoinHooks::CheckNameTxInputs(const CTransaction& tx,
                                       const vector<CTxOut>& vPrevOut,
                                       const vector<CDiskTxPos>& vPrevPos,
                                       int nMinedHeight, string& strReason)
{
    strReason.clear();
    NameTxInfo nti;
    if (tx.nVersion != NAMECOIN_TX_VERSION || !DecodeNameTx(tx, nti))
        return true;
    bool fFound = false;
    int nInput = 0;
    NameTxInfo prev;
    if (!FindPrevNameInput(vPrevOut, nMinedHeight, fFound, nInput, prev))
    {
        strReason = "multiple name inputs";
        return false;
    }
    if (vPrevPos.size() != vPrevOut.size())
    {
        strReason = "input positions are incomplete";
        return false;
    }
    if (nti.op != OP_NAME_NEW)
    {
        if (fFound && prev.op == OP_NAME_COMMIT)
        {
            strReason = "only name_new may spend a name commit";
            return false;
        }
        // Same predicate connect applies, so nothing unindexable is relayed or mined.
        if (!fFound || (prev.op != OP_NAME_NEW && prev.op != OP_NAME_UPDATE))
        {
            strReason = "name op does not spend a name output";
            return false;
        }
        if (prev.vchName != nti.vchName)
        {
            strReason = "name op spends a different name";
            return false;
        }
        CNameDB dbName("r");
        CNameRecord rec;
        if (!dbName.ReadName(nti.vchName, rec) ||
            !CheckNameTxPos(rec.vtxPos, vPrevPos[nInput]))
        {
            strReason = "name op does not spend the indexed tail";
            return false;
        }
        if (!NameActive(dbName, nti.vchName, nMinedHeight))
        {
            strReason = "name is not active";
            return false;
        }
        return true;
    }
    if (NameActive(nti.vchName, nMinedHeight))
    {
        strReason = "name_new on an active name";
        return false;
    }
    if (!IsIDNSCommitActive(nMinedHeight))
        return true;
    return CheckNameReveal(tx, nti, fFound, prev,
                           fFound ? vPrevPos[nInput] : CDiskTxPos(),
                           pindexBest, nMinedHeight, strReason);
}

// Relay/production policy, input-dependent half. name_delete buys no term and
// owes no name fee, so it stays on the ordinary minimum like any other tx.
bool CNamecoinHooks::CheckNameTxFee(const CTransaction& tx, int64_t nFees,
                                    bool& fPaidNameFeeOut, string& strReason)
{
    fPaidNameFeeOut = false;
    strReason.clear();

    NameTxInfo nti;
    if (tx.nVersion != NAMECOIN_TX_VERSION || !DecodeNameTx(tx, nti))
    {
        uint256 hashCommit;
        int nCommitOut = -1;
        if (tx.nVersion == NAMECOIN_TX_VERSION && DecodeNameCommitTx(tx, hashCommit, nCommitOut))
            return true;
        strReason = "not a decodable name transaction";
        return false;
    }

    if (nti.op != OP_NAME_NEW && nti.op != OP_NAME_UPDATE)
        return true;

    const int nMinedHeight = pindexBest ? pindexBest->nHeight + 1 : 0;
    const int64_t nPremium = nti.op == OP_NAME_NEW && IsIDNSCommitActive(nMinedHeight)
                                 ? GetNamePremium(nti.vchName) : 0;
    if (!NameFeeCovers(pindexBest, nti, nFees, nPremium))
    {
        strReason = strprintf("fee %" PRId64 " does not cover the rate for a %d-day term%s",
                              nFees, nti.nRentalDays,
                              nPremium ? strprintf(" plus the %s INN short-name premium",
                                                   FormatMoney(nPremium).c_str()).c_str() : "");
        return false;
    }

    fPaidNameFeeOut = true;
    return true;
}

bool checkNameValues(NameTxInfo& ret)
{
    ret.err_msg = "";
    if (ret.vchName.size() > MAX_NAME_LENGTH)
        ret.err_msg.append("name is too long.\n");

    if (ret.vchValue.size() > MAX_VALUE_LENGTH)
        ret.err_msg.append("value is too long.\n");

    if (ret.op == OP_NAME_NEW && ret.nRentalDays < 1)
        ret.err_msg.append("rental days must be greater than 0.\n");

    if (ret.op == OP_NAME_UPDATE && ret.nRentalDays < 0)
        ret.err_msg.append("rental days must be greater or equal 0.\n");

    // Decode keeps the pre-v5 bound so historical name txs stay decodable and
    // re-index identically. The 180-day term bound is enforced at creation
    // (createNameScript) and, height-gated, on the indexing path (ConnectInputs).
    if (ret.nRentalDays > MAX_RENTAL_DAYS_PRE_V5)
        ret.err_msg.append("rental days value is too large.\n");

    if (ret.err_msg != "")
        return false;
    return true;
}

// read name script and extract: name, value and rentalDays
// optionaly it can extract destination address and check if tx is mine (note: it does not check if address is valid)
bool DecodeNameScript(const CScript& script, NameTxInfo &ret, bool checkValuesCorrectness  /* = true */, bool checkAddressAndIfIsMine  /* = false */)
{
    CScript::const_iterator pc = script.begin();
    return DecodeNameScript(script, ret, pc, checkValuesCorrectness, checkAddressAndIfIsMine);
}

bool DecodeNameScript(const CScript& script, NameTxInfo& ret, CScript::const_iterator& pc, bool checkValuesCorrectness, bool checkAddressAndIfIsMine)
{
    // script structure:
    // (name_new | name_update) << OP_DROP << name << days << OP_2DROP << val1 << val2 << .. << valn << OP_DROP2 << OP_DROP2 << ..<< (OP_DROP2 | OP_DROP) << paytoscripthash
    // or
    // name_delete << OP_DROP << name << OP_DROP << paytoscripthash

    // NOTE: script structure is strict - it must not contain anything else in the midle of it to be a valid name script. It can, however, contain anything else after the correct structure have been read.

    // read op
    ret.err_msg = "failed to read op";
    opcodetype opcode;
    if (!script.GetOp(pc, opcode))
        return false;
    if (opcode < OP_1 || opcode > OP_16)
        return false;
    ret.op = opcode - OP_1 + 1;

    if (ret.op != OP_NAME_NEW && ret.op != OP_NAME_UPDATE && ret.op != OP_NAME_DELETE &&
        ret.op != OP_NAME_COMMIT)
        return false;

    ret.err_msg = "failed to read OP_DROP after op_type";
    if (!script.GetOp(pc, opcode))
        return false;
    if (opcode != OP_DROP)
        return false;

    vector<unsigned char> vch;

    // read name
    ret.err_msg = "failed to read name";
    if (!script.GetOp(pc, opcode, vch))
        return false;
    if ((opcode == OP_DROP || opcode == OP_2DROP) || !(opcode >= 0 && opcode <= OP_PUSHDATA4))
        return false;
    ret.vchName = vch;

    // name_commit: OP_4 OP_DROP <commitment32> OP_DROP <owner>
    if (ret.op == OP_NAME_COMMIT)
    {
        ret.err_msg = "failed to read OP_DROP in name_commit";
        if (ret.vchName.size() != 32)
            return false;
        if (!script.GetOp(pc, opcode))
            return false;
        if (opcode != OP_DROP)
            return false;
        ret.err_msg = "";
        if (checkAddressAndIfIsMine)
        {
            CTxDestination address;
            CScript scriptPubKey(pc, script.end());
            if (ExtractDestination(scriptPubKey, address))
                ret.strAddress = CBitcoinAddress(address).ToString();
            ret.fIsMine = IsMine(*pwalletMain, address);
        }
        return true;
    }

    // if name_delete - read OP_DROP after name and exit.
    if (ret.op == OP_NAME_DELETE)
    {
        ret.err_msg = "failed to read OP2_DROP in name_delete";
        if (!script.GetOp(pc, opcode))
            return false;
        if (opcode != OP_DROP)
            return false;
        ret.err_msg = "";
        ret.fIsMine = true; // name_delete should be always our transaction.
        return true;
    }

    // read rental days
    ret.err_msg = "failed to read rental days";
    if (!script.GetOp(pc, opcode, vch))
        return false;
    if ((opcode == OP_DROP || opcode == OP_2DROP) || !(opcode >= 0 && opcode <= OP_PUSHDATA4))
        return false;
    ret.nRentalDays = CBigNum(vch).getint();

    // read OP_2DROP after name and rentalDays
    ret.err_msg = "failed to read delimeter i in: name << rental << i << value";
    if (!script.GetOp(pc, opcode))
        return false;
    if (opcode != OP_2DROP)
        return false;

    // read value
    ret.err_msg = "failed to read value";
    int valueSize = 0;
    for (;;)
    {
        if (!script.GetOp(pc, opcode, vch))
            return false;
        if (opcode == OP_DROP || opcode == OP_2DROP)
            break;
        if (!(opcode >= 0 && opcode <= OP_PUSHDATA4))
            return false;
        ret.vchValue.insert(ret.vchValue.end(), vch.begin(), vch.end());
        valueSize++;
    }
    pc--;

    // read next delimiter and move the pc after it
    ret.err_msg = "failed to read correct number of DROP operations after value"; //sucess! we have read name script structure
    int delimiterSize = 0;
    while (opcode == OP_DROP || opcode == OP_2DROP)
    {
        if (!script.GetOp(pc, opcode))
            break;
        if (opcode == OP_2DROP)
            delimiterSize += 2;
        if (opcode == OP_DROP)
            delimiterSize += 1;
    }
    pc--;

    if (valueSize != delimiterSize)
        return false;


    ret.err_msg = "";     //sucess! we have read name script structure without errors!
    if (checkValuesCorrectness)
    {
        if (!checkNameValues(ret))
            return false;
    }

    if (checkAddressAndIfIsMine)
    {
        //read address
        CTxDestination address;
        CScript scriptPubKey(pc, script.end());
        if (!ExtractDestination(scriptPubKey, address))
            ret.strAddress = "";
        ret.strAddress = CBitcoinAddress(address).ToString();

        // check if this is mine destination
        ret.fIsMine = IsMine(*pwalletMain, address);
    }

    return true;
}

//returns first name operation. I.e. name_new from chain like name_new->name_update->name_update->...->name_update
bool GetFirstTxOfName(CNameDB& dbName, const vector<unsigned char> &vchName, CTransaction& tx)
{
    CNameRecord nameRec;
    if (!dbName.ReadName(vchName, nameRec) || nameRec.vtxPos.empty())
        return false;
    CNameIndex& txPos = nameRec.vtxPos[nameRec.nLastActiveChainIndex];

    if (!tx.ReadFromDisk(txPos.txPos))
        return error("GetFirstTxOfName() : could not read tx from disk");
    return true;
}

bool GetLastTxOfName(CNameDB& dbName, const vector<unsigned char> &vchName, CTransaction& tx, CNameRecord &nameRec)
{
    if (!dbName.ReadName(vchName, nameRec))
        return false;
    if (nameRec.deleted() || nameRec.vtxPos.empty())
        return false;

    CNameIndex& txPos = nameRec.vtxPos.back();

    if (!tx.ReadFromDisk(txPos.txPos))
        return error("GetLastTxOfName() : could not read tx from disk");
    return true;
}

bool GetLastTxOfName(CNameDB& dbName, const vector<unsigned char> &vchName, CTransaction& tx)
{
    CNameRecord nameRec;
    return GetLastTxOfName(dbName, vchName, tx, nameRec);
}


bool GetNameCurrentAddress(const vector<unsigned char> &vchName, CBitcoinAddress &address, string &error)
{
    CNameDB dbName("r");
    if (!dbName.ExistsName(vchName))
    {
        error = "Name not found";
        return false;
    }

    CTransaction tx;
    NameTxInfo nti;
    if (!(GetLastTxOfName(dbName, vchName, tx) && DecodeNameTx(tx, nti, false, true)))
    {
        error = "Failed to read/decode last name transaction";
        return false;
    }

    address.SetString(nti.strAddress);
    if (!address.IsValid())
    {
        error = "Name contains invalid address"; // this error should never happen, and if it does - this probably means that client blockchain database is corrupted
        return false;
    }

    if (!NameActive(dbName, vchName))
    {
        stringstream ss;
        ss << "This name have expired. If you still wish to send money to it's last owner you can use this command:\n"
           << "sendtoaddress " << address.ToString() << " <your_amount> ";
        error = ss.str();
        return false;
    }

    return true;
}

bool CNamecoinHooks::IsMine(const CTxOut& txout)
{
    CScript scriptPubKey;
    if (!RemoveNameScriptPrefix(txout.scriptPubKey, scriptPubKey))
        return false;

    return ::IsMine(*pwalletMain, scriptPubKey);
}

Value name_list(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 1)
        throw runtime_error(
                "name_list [<name>]\n"
                "list my own names"
                );

    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    vector<unsigned char> vchNameUniq;
    if (params.size() == 1)
        vchNameUniq = vchFromValue(params[0]);

    map<vector<unsigned char>, NameTxInfo> mapNames, mapPending;
    GetNameList(vchNameUniq, mapNames, mapPending);

    Array oRes;
    BOOST_FOREACH(const PAIRTYPE(vector<unsigned char>, NameTxInfo)& item, mapNames)
    {
        Object oName;
        oName.push_back(Pair("name", stringFromVch(item.second.vchName)));
        oName.push_back(Pair("value", stringFromVch(item.second.vchValue)));
        if (item.second.fIsMine == false)
            oName.push_back(Pair("transferred", true));
        oName.push_back(Pair("address", item.second.strAddress));
        oName.push_back(Pair("expires_in", item.second.nExpiresAt - pindexBest->nHeight));
        if (item.second.nExpiresAt - pindexBest->nHeight <= 0)
            oName.push_back(Pair("expired", true));

        oRes.push_back(oName);
    }
    return oRes;
}

// read wallet name txs and extract: name, value, rentalDays, nOut and nExpiresAt
void GetNameList(const vector<unsigned char> &vchNameUniq, map<vector<unsigned char>, NameTxInfo> &mapNames, map<vector<unsigned char>, NameTxInfo> &mapPending)
{
    CNameDB dbName("r");
    LOCK2(cs_main, pwalletMain->cs_wallet);

    // add all names from wallet tx that are in blockchain
    for (PAIRTYPE(const uint256, CWalletTx)& item : pwalletMain->mapWallet)
    {
        NameTxInfo ntiWalllet;
        if (!DecodeNameTx(item.second, ntiWalllet, false, false))
            continue;

        if (mapNames.count(ntiWalllet.vchName)) // already added info about this name
            continue;

        CTransaction tx;
        CNameRecord nameRec;
        if (!GetLastTxOfName(dbName, ntiWalllet.vchName, tx, nameRec))
            continue;

        NameTxInfo nti;
        if (!DecodeNameTx(tx, nti, false, true))
            continue;

        if (vchNameUniq.size() > 0 && vchNameUniq != nti.vchName)
            continue;

        if (!dbName.ExistsName(nti.vchName))
            continue;

        nti.nExpiresAt = nameRec.nExpiresAt;
        mapNames[nti.vchName] = nti;
    }

    // add all pending names
    for (PAIRTYPE(const vector<unsigned char>, set<uint256>)& item : mapNamePending)
    {
        if (!item.second.size())
            continue;

        // if there is a set of pending op on a single name - select last one, by nTime
        CTransaction tx;
        tx.nTime = 0;
        bool found = false;
        for (uint256 hash : item.second)
        {
            if (!mempool.exists(hash))
                continue;
            if (mempool.mapTx[hash].nTime > tx.nTime)
            {
                tx = mempool.mapTx[hash];
                found = true;
            }
        }

        if (!found)
            continue;

        NameTxInfo nti;
        if (!DecodeNameTx(tx, nti, false, true))
            continue;

        if (vchNameUniq.size() > 0 && vchNameUniq != nti.vchName)
            continue;

        mapPending[nti.vchName] = nti;
    }
}

Value name_debug(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1)
        throw runtime_error(
            "name_debug\n"
            "Dump pending transactions id in the debug file.\n");

    printf("Pending:\n----------------------------\n");
    pair<vector<unsigned char>, set<uint256> > pairPending;

    {
        LOCK(cs_main);
        BOOST_FOREACH(pairPending, mapNamePending)
        {
            string name = stringFromVch(pairPending.first);
            printf("%s :\n", name.c_str());
            uint256 hash;
            BOOST_FOREACH(hash, pairPending.second)
            {
                printf("    ");
                if (!pwalletMain->mapWallet.count(hash))
                    printf("foreign ");
                printf("    %s\n", hash.GetHex().c_str());
            }
        }
    }
    printf("----------------------------\n");
    return true;
}

Value sendtoname(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 2 || params.size() > 5)
        throw runtime_error(
            "sendtoname <name> <amount> [comment] [comment-to] [narration]\n"
            "<amount> is a real and is rounded to the nearest 0.000001"
            + HelpRequiringPassphrase());

    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    EnsureWalletIsUnlocked();

    vector<unsigned char> vchName = vchFromValue(params[0]);
    NameTxInfo nti;
    {
        LOCK(cs_main);
        CNameRecord nameRec;
        CNameDB dbName("r");
        if (!dbName.ReadName(vchName, nameRec))
            throw JSONRPCError(RPC_WALLET_ERROR, "failed to read from name DB");

        if (nameRec.vtxPos.size() < 1)
            throw JSONRPCError(RPC_WALLET_ERROR, "no result returned");

        if (nameRec.deleted())
            throw JSONRPCError(RPC_WALLET_ERROR, "name is deleted");

        if (nameRec.nExpiresAt - pindexBest->nHeight <= 0)
            throw JSONRPCError(RPC_WALLET_ERROR, "name is expired");

        CTransaction tx;
        if (!tx.ReadFromDisk(nameRec.vtxPos.back().txPos))
            throw JSONRPCError(RPC_WALLET_ERROR, "failed to read from disk");

        if (!DecodeNameTx(tx, nti, false, true))
            throw JSONRPCError(RPC_WALLET_ERROR, "failed to decode name");
    }

    if (nti.strAddress.empty())
        throw JSONRPCError(RPC_WALLET_ERROR, "name has no address");

    CBitcoinAddress address(nti.strAddress);
    if (!address.IsValid())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid name address");

    int64_t nAmount = AmountFromValue(params[1]);

    CWalletTx wtx;

    std::string sNarr;
    if (params.size() > 2 && params[2].type() != null_type && !params[2].get_str().empty())
        sNarr = params[2].get_str();
    if (sNarr.length() > 24)
        throw runtime_error("Narration must be 24 characters or less.");

    if (params.size() > 2 && params[2].type() != null_type && !params[2].get_str().empty())
        wtx.mapValue["comment"] = params[2].get_str();
    if (params.size() > 3 && params[3].type() != null_type && !params[3].get_str().empty())
        wtx.mapValue["to"]      = params[3].get_str();
    if (params.size() > 4 && params[4].type() != null_type && !params[4].get_str().empty())
        sNarr                   = params[4].get_str();
    if (sNarr.length() > 24)
        throw runtime_error("Narration must be 24 characters or less.");

    string strError = pwalletMain->SendMoneyToDestination(address.Get(), nAmount, sNarr, wtx);
    if (strError != "")
        throw JSONRPCError(RPC_WALLET_ERROR, strError);

    return wtx.GetHash().GetHex();
}

Value name_history(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw runtime_error(
            "name_history <name>\n"
            "List all transactions for a name, showing its complete history.\n"
            );

    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    vector<unsigned char> vchName = vchFromValue(params[0]);
    string name = stringFromVch(vchName);

    Array history;
    {
        LOCK(cs_main);
        CNameRecord nameRec;
        CNameDB dbName("r");
        if (!dbName.ReadName(vchName, nameRec))
            throw JSONRPCError(RPC_WALLET_ERROR, "failed to read from name DB");

        if (nameRec.vtxPos.empty())
            throw JSONRPCError(RPC_WALLET_ERROR, "no history found for this name");

        // Iterate through all txs
        for (unsigned int i = 0; i < nameRec.vtxPos.size(); i++)
        {
            CTransaction tx;
            if (!tx.ReadFromDisk(nameRec.vtxPos[i].txPos))
                continue;

            NameTxInfo nti;
            if (!DecodeNameTx(tx, nti, false, true))
                continue;

            Object entry;
            entry.push_back(Pair("name", name));
            entry.push_back(Pair("value", stringFromVch(nti.vchValue)));
            entry.push_back(Pair("txid", tx.GetHash().GetHex()));
            entry.push_back(Pair("address", nti.strAddress));
            entry.push_back(Pair("height", nameRec.vtxPos[i].nHeight));
            entry.push_back(Pair("time", (boost::int64_t)tx.nTime));

            string opName;
            switch (nameRec.vtxPos[i].op) {
                case OP_NAME_NEW: opName = "name_new"; break;
                case OP_NAME_UPDATE: opName = "name_update"; break;
                case OP_NAME_DELETE: opName = "name_delete"; break;
                default: opName = "unknown"; break;
            }
            entry.push_back(Pair("op", opName));

            history.push_back(entry);
        }

        Object status;
        status.push_back(Pair("total_transactions", (int)nameRec.vtxPos.size()));
        status.push_back(Pair("expires_at", nameRec.nExpiresAt));
        status.push_back(Pair("expires_in", nameRec.nExpiresAt - pindexBest->nHeight));
        status.push_back(Pair("deleted", nameRec.deleted()));
        status.push_back(Pair("expired", nameRec.nExpiresAt - pindexBest->nHeight <= 0));
        history.push_back(status);
    }

    return history;
}

Value name_show(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "name_show <name> [filepath]\n"
            "Show values of a name.\n"
            "If filepath is specified name value will be saved in that file in binary format (file will be overwritten!).\n"
            );

    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    Object oName;
    vector<unsigned char> vchName = vchFromValue(params[0]);
    string name = stringFromVch(vchName);
    NameTxInfo nti;
    {
        LOCK(cs_main);
        CNameRecord nameRec;
        CNameDB dbName("r");
        if (!dbName.ReadName(vchName, nameRec))
            throw JSONRPCError(RPC_WALLET_ERROR, "failed to read from name DB");

        if (nameRec.vtxPos.size() < 1)
            throw JSONRPCError(RPC_WALLET_ERROR, "no result returned");

        CTransaction tx;
        if (!tx.ReadFromDisk(nameRec.vtxPos.back().txPos))
            throw JSONRPCError(RPC_WALLET_ERROR, "failed to read from from disk");

        if (!DecodeNameTx(tx, nti, false, true))
            throw JSONRPCError(RPC_WALLET_ERROR, "failed to decode name");

        oName.push_back(Pair("name", name));
        string value = stringFromVch(nti.vchValue);
        oName.push_back(Pair("value", value));
        oName.push_back(Pair("txid", tx.GetHash().GetHex()));
        oName.push_back(Pair("address", nti.strAddress));
        oName.push_back(Pair("expires_in", nameRec.nExpiresAt - pindexBest->nHeight));
        oName.push_back(Pair("expires_at", nameRec.nExpiresAt));
        oName.push_back(Pair("time", (boost::int64_t)tx.nTime));
        if (nameRec.deleted())
            oName.push_back(Pair("deleted", true));
        else
            if (nameRec.nExpiresAt - pindexBest->nHeight <= 0)
                oName.push_back(Pair("expired", true));
    }

    if (params.size() > 1)
    {
        string filepath = params[1].get_str();
        ofstream file;
        file.open(filepath.c_str(), ios::out | ios::binary | ios::trunc);
        if (!file.is_open())
            throw JSONRPCError(RPC_PARSE_ERROR, "Failed to open file. Check if you have permission to open it.");

        if (!nti.vchValue.empty())
            file.write((const char*)nti.vchValue.data(), nti.vchValue.size());
        file.close();
    }

    return oName;
}

Value name_rendezvous(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "name_rendezvous <name> [connect]\n"
            "Classify a name's value as a conventional record or a Tor rendezvous descriptor.\n"
            "With connect=true, also dial the service through the -idnssocks SOCKS5 endpoint\n"
            "and report only whether the dial succeeded.\n"
            "No form of this call reports an address for the service. A rendezvous is dialled\n"
            "by hostname, so this node never learns the service's IP and has none to print.\n"
            );

    const bool fConnect = params.size() > 1 && params[1].get_bool();

    const vector<unsigned char> vchName = vchFromValue(params[0]);
    vector<unsigned char> vchValue;
    {
        LOCK(cs_main);
        if (!GetNameValue(vchName, vchValue, true))
            throw JSONRPCError(RPC_WALLET_ERROR, "name is not active");
    }

    const string strValue = stringFromVch(vchValue);
    Object oInfo = IDnsValueInfo(stringFromVch(vchName), strValue);
    if (!fConnect)
        return oInfo;

    CIDnsRendezvous rendezvous;
    string strErr;
    if (ClassifyIDnsValue(strValue, rendezvous, strErr) != IDNS_VALUE_RENDEZVOUS)
    {
        oInfo.push_back(Pair("connected", false));
        oInfo.push_back(Pair("connect_error", "value is not a resolvable rendezvous descriptor"));
        return oInfo;
    }

    SOCKET hSocket = INVALID_SOCKET;
    const bool fConnected = ConnectIDnsRendezvous(rendezvous, hSocket, strErr);
    if (fConnected)
        CloseSocket(hSocket);
    oInfo.push_back(Pair("connected", fConnected));
    if (!fConnected)
        oInfo.push_back(Pair("connect_error", strErr));
    return oInfo;
}

Value name_rendezvous_encode(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 2)
        throw runtime_error(
            "name_rendezvous_encode <onionhost> <port>\n"
            "Build the canonical rendezvous descriptor value for a v3 onion service.\n"
            "Pass the result to name_new or name_update as the name value.\n"
            "The hostname is lowercased; the v3 checksum is not verified.\n"
            );

    const int nPort = params[1].get_int();
    string strValue, strErr;
    if (!BuildIDnsRendezvous(params[0].get_str(), nPort, strValue, strErr))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);

    Object oOut;
    oOut.push_back(Pair("value", strValue));
    oOut.push_back(Pair("length", (int)strValue.size()));
    return oOut;
}

bool createNameScript(CScript& nameScript, const vector<unsigned char> &vchName, const vector<unsigned char> &vchValue, int nRentalDays, int op, string& err_msg);
bool IsWalletLocked(NameTxReturn& ret);

// Policy for values in the descriptor and sealed families: unparseable ones are refused.
static bool CheckIDnsFamilyValue(const vector<unsigned char>& vchValue, string& strErr)
{
    const string strValue = stringFromVch(vchValue);
    if (IsIDnsRendezvousFamily(strValue))
    {
        CIDnsRendezvous r;
        return ParseIDnsRendezvous(strValue, r, strErr);
    }
    if (IsIDnsSealedToRecipients(strValue))
    {
        size_t n = 0;
        return CheckIDnsRecipientRecord(strValue, n, strErr);
    }
    if (IsIDnsSealedFamily(strValue))
    {
        const string strTag = IDNS_SEALED_NAME_TAG;
        if (strValue.compare(0, strTag.size(), strTag) != 0)
        {
            strErr = "unknown sealed record version";
            return false;
        }
        const string strBody = strValue.substr(strTag.size());
        bool fInvalid = false;
        const vector<unsigned char> v = DecodeBase64(strBody.c_str(), &fInvalid);
        if (fInvalid || v.size() <= 28 || EncodeBase64(&v[0], v.size()) != strBody)
        {
            strErr = "malformed sealed record";
            return false;
        }
    }
    return true;
}

// Owner key for a name, derived from the IV5 shielded seed: never in the transparent keypool,
// recoverable from the recovery phrase.
static bool DeriveNameOwnerKey(const vector<unsigned char>& vchName, CKey& keyOut, string& strErr)
{
    CKeyingMaterial seed;
    if (!pwalletMain->GetPrivacyVNextSeed(seed) || seed.size() != 32)
    {
        strErr = "wallet has no unlocked IV5 shielded seed";
        return false;
    }
    for (unsigned char nCounter = 0; nCounter < 16; nCounter++)
    {
        static const char TAG[] = "innova-idns-owner";
        vector<unsigned char> msg(TAG, TAG + sizeof(TAG) - 1);
        msg.push_back(nCounter);
        msg.insert(msg.end(), vchName.begin(), vchName.end());
        unsigned char out[64];
        unsigned int nOut = 0;
        if (!HMAC(EVP_sha512(), &seed[0], seed.size(), &msg[0], msg.size(), out, &nOut) || nOut != 64)
        {
            OPENSSL_cleanse(&seed[0], seed.size());
            strErr = "owner key derivation failed";
            return false;
        }
        CSecret secret(out, out + 32);
        OPENSSL_cleanse(out, sizeof(out));
        CKey key;
        if (key.SetSecret(secret, true) && key.IsValid())
        {
            OPENSSL_cleanse(&secret[0], secret.size());
            OPENSSL_cleanse(&seed[0], seed.size());
            keyOut = key;
            return true;
        }
        OPENSSL_cleanse(&secret[0], secret.size());
    }
    OPENSSL_cleanse(&seed[0], seed.size());
    strErr = "owner key derivation failed";
    return false;
}

// Owner script for a new name op: an IV5-derived key when requested, else a fresh keypool key.
static bool GetNameOwnerDestination(const vector<unsigned char>& vchName, bool fShieldedOwner,
                                    CScript& scriptOut, string& strErr)
{
    if (fShieldedOwner)
    {
        CKey key;
        if (!DeriveNameOwnerKey(vchName, key, strErr))
            return false;
        const CPubKey pub = key.GetPubKey();
        if (!pwalletMain->HaveKey(pub.GetID()) && !pwalletMain->AddKey(key))
        {
            strErr = "failed to store the name owner key";
            return false;
        }
        scriptOut = GetScriptForDestination(pub.GetID());
        return true;
    }
    CPubKey pub;
    if (!GetNameDestinationKey(pub))
    {
        strErr = "failed to get key from pool";
        return false;
    }
    scriptOut = GetScriptForDestination(pub.GetID());
    return true;
}

// Salt for a commit, recomputable from the owner key, so nothing is stored between commit and reveal.
static bool NameCommitSalt(const CKey& keyOwner, const vector<unsigned char>& vchName,
                           vector<unsigned char>& vchSaltOut)
{
    bool fCompressed = false;
    CSecret secret = keyOwner.GetSecret(fCompressed);
    if (secret.size() != 32)
        return false;
    static const char TAG[] = "innova-idns-salt";
    vector<unsigned char> msg(TAG, TAG + sizeof(TAG) - 1);
    msg.insert(msg.end(), vchName.begin(), vchName.end());
    unsigned char out[32];
    unsigned int nOut = 0;
    const bool fOk = HMAC(EVP_sha256(), &secret[0], secret.size(), &msg[0], msg.size(), out, &nOut) && nOut == 32;
    OPENSSL_cleanse(&secret[0], secret.size());
    if (!fOk)
        return false;
    vchSaltOut.assign(out, out + 32);
    return true;
}

static bool NameOwnerKey(const CScript& scriptOwner, CKey& keyOut)
{
    CTxDestination dest;
    if (!ExtractDestination(scriptOwner, dest))
        return false;
    const CKeyID* pKeyID = boost::get<CKeyID>(&dest);
    return pKeyID && pwalletMain->GetKey(*pKeyID, keyOut);
}

// One ordinary send to a new key; the name op then spends only that output.
static bool FundNameOpIsolated(CAmount nAmount, uint256& hashFund, unsigned int& nOutFund,
                               string& strErr)
{
    CPubKey pub;
    if (!pwalletMain->GetKeyFromPool(pub, false))
    {
        strErr = "failed to get key from pool";
        return false;
    }
    const CScript script = GetScriptForDestination(pub.GetID());
    vector<pair<CScript, int64_t> > vecSend;
    vecSend.push_back(make_pair(script, nAmount));
    CWalletTx wtx;
    CReserveKey reservekey(pwalletMain);
    int64_t nFee = 0;
    int32_t nChangePos = -1;
    if (!pwalletMain->CreateTransaction(vecSend, wtx, reservekey, nFee, nChangePos, NULL, NULL, &strErr))
    {
        if (strErr.empty())
            strErr = strprintf("could not fund the name operation with %s INN", FormatMoney(nAmount).c_str());
        return false;
    }
    MarkPrivateRelayOrigin(wtx.GetHash());
    wtx.mapValue["privrelay"] = "1";
    if (!pwalletMain->CommitTransaction(wtx, reservekey))
    {
        strErr = "the funding transaction was rejected";
        return false;
    }
    for (unsigned int i = 0; i < wtx.vout.size(); i++)
        if (wtx.vout[i].scriptPubKey == script && wtx.vout[i].nValue == nAmount)
        {
            hashFund = wtx.GetHash();
            nOutFund = i;
            return true;
        }
    strErr = "funding output not found";
    return false;
}

// Creates and relays a name op whose only inputs are wtxNameIn's name output and, when more
// value is needed, one isolated funding output. Change goes to a fresh key.
static bool SendNameOp(const vector<pair<CScript, CAmount> >& vecSend, const CWalletTx& wtxNameIn,
                       CAmount nFeeInput, CWalletTx& wtxNew, string& strErr)
{
    if (fWalletUnlockStakingOnly)
    {
        strErr = "wallet is unlocked for staking only";
        return false;
    }
    CAmount nOut = 0;
    size_t nBytes = 400;
    for (unsigned int i = 0; i < vecSend.size(); i++)
    {
        nOut += vecSend[i].second;
        nBytes += vecSend[i].first.size() + 40;
    }
    const bool fNameIn = !wtxNameIn.IsNull();
    const unsigned int nNameOut = fNameIn ? IndexOfNameOutput(wtxNameIn) : 0;
    const CAmount nCredit = fNameIn ? wtxNameIn.vout[nNameOut].nValue : 0;
    const CAmount nNeed = nOut + max(nFeeInput, MIN_TX_FEE) +
                          MIN_TX_FEE * (CAmount)(3 + nBytes / 1000) - nCredit;

    const CWalletTx* pwtxFund = NULL;
    unsigned int nFundOut = 0;
    if (nNeed > 0)
    {
        uint256 hashFund;
        if (!FundNameOpIsolated(max(nNeed, MIN_TXOUT_AMOUNT), hashFund, nFundOut, strErr))
            return false;
        map<uint256, CWalletTx>::const_iterator it = pwalletMain->mapWallet.find(hashFund);
        if (it == pwalletMain->mapWallet.end())
        {
            strErr = "funding transaction is not in the wallet";
            return false;
        }
        pwtxFund = &it->second;
    }
    const CAmount nIn = nCredit + (pwtxFund ? pwtxFund->vout[nFundOut].nValue : 0);

    CReserveKey reservekey(pwalletMain);
    CPubKey pubChange;
    if (!reservekey.GetReservedKey(pubChange))
    {
        strErr = "failed to get a change key";
        return false;
    }
    const CScript scriptChange = GetScriptForDestination(pubChange.GetID());

    CAmount nFee = max(nFeeInput, MIN_TX_FEE);
    for (int nTry = 0; nTry < 8; nTry++)
    {
        CTransaction tx;
        tx.nVersion = wtxNew.nVersion;
        for (unsigned int i = 0; i < vecSend.size(); i++)
            tx.vout.push_back(CTxOut(vecSend[i].second, vecSend[i].first));
        CAmount nChange = nIn - nOut - nFee;
        if (nChange < 0)
        {
            strErr = "insufficient funds for the name operation fee";
            return false;
        }
        if (nChange > 0 && nChange < MIN_TXOUT_AMOUNT)
        {
            nFee += nChange;
            nChange = 0;
        }
        if (nChange > 0)
            tx.vout.insert(tx.vout.begin() + GetRandInt(tx.vout.size() + 1), CTxOut(nChange, scriptChange));
        if (fNameIn)
            tx.vin.push_back(CTxIn(wtxNameIn.GetHash(), nNameOut));
        if (pwtxFund)
            tx.vin.push_back(CTxIn(pwtxFund->GetHash(), nFundOut));
        unsigned int nIdx = 0;
        if (fNameIn && !SignNameSignatureINN(*pwalletMain, wtxNameIn, tx, nIdx++))
        {
            strErr = "signing the name input failed";
            return false;
        }
        if (pwtxFund && !SignSignature(*pwalletMain, *pwtxFund, tx, nIdx++))
        {
            strErr = "signing the funding input failed";
            return false;
        }
        const unsigned int nSize = ::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION);
        if (nSize >= MAX_STANDARD_TX_SIZE)
        {
            strErr = "name transaction too large";
            return false;
        }
        const CAmount nMinFee = max(nFeeInput, tx.GetMinFee(1, GMF_SEND, nSize));
        if (nFee < nMinFee)
        {
            nFee = nMinFee;
            continue;
        }
        *static_cast<CTransaction*>(&wtxNew) = tx;
        wtxNew.BindWallet(pwalletMain);
        wtxNew.fTimeReceivedIsTxTime = true;
        wtxNew.fFromMe = true;
        {
            CTxDB txdb("r");
            wtxNew.AddSupportingTransactions(txdb);
        }
        if (nChange == 0)
            reservekey.ReturnKey();
        MarkPrivateRelayOrigin(wtxNew.GetHash());
        wtxNew.mapValue["privrelay"] = "1";
        if (!pwalletMain->CommitTransaction(wtxNew, reservekey))
        {
            strErr = "the name transaction was rejected";
            return false;
        }
        return true;
    }
    strErr = "name transaction fee did not settle";
    return false;
}

// The unspent wallet commit that opens to vchName, with its owner script and salt.
static bool FindWalletNameCommit(const vector<unsigned char>& vchName, const CWalletTx*& pwtxOut,
                                 CScript& scriptOwnerOut, vector<unsigned char>& vchSaltOut)
{
    for (map<uint256, CWalletTx>::const_iterator it = pwalletMain->mapWallet.begin();
         it != pwalletMain->mapWallet.end(); ++it)
    {
        const CWalletTx& wtx = it->second;
        uint256 hashCommit;
        int nOut = -1;
        if (!DecodeNameCommitTx(wtx, hashCommit, nOut) || wtx.IsSpent(nOut))
            continue;
        CScript scriptOwner;
        CKey key;
        vector<unsigned char> vchSalt;
        if (!GetNameOwnerScript(wtx.vout[nOut].scriptPubKey, scriptOwner) ||
            !NameOwnerKey(scriptOwner, key) || !NameCommitSalt(key, vchName, vchSalt) ||
            NameCommitment(vchName, vchSalt, scriptOwner) != hashCommit)
            continue;
        pwtxOut = &wtx;
        scriptOwnerOut = scriptOwner;
        vchSaltOut = vchSalt;
        return true;
    }
    return false;
}

static bool ParseBoolParam(const Value& v)
{
    if (v.type() == bool_type)
        return v.get_bool();
    if (v.type() == int_type)
        return v.get_int() != 0;
    const string s = v.get_str();
    return s == "1" || s == "true";
}

Value name_commit(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "name_commit <name> [shieldedowner]\n"
            "Commits to registering <name> without revealing it. Reveal with name_reveal once the\n"
            "commit has the required depth and before the reveal window closes.\n"
            "With [shieldedowner] (default: when the wallet has an IV5 seed) the name is owned by a\n"
            "key derived from the IV5 shielded seed.\n"
            "Funded from a fresh isolated output; change goes to a fresh address."
            + HelpRequiringPassphrase());
    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    const vector<unsigned char> vchName = vchFromValue(params[0]);
    if (vchName.empty() || vchName.size() > MAX_NAME_LENGTH)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "invalid name length");
    const bool fShieldedOwner = params.size() > 1 ? ParseBoolParam(params[1])
                                                  : pwalletMain->HasPrivacyVNextSeed();

    NameTxReturn ret;
    if (IsWalletLocked(ret))
        throw JSONRPCError(ret.err_code, ret.err_msg);

    CWalletTx wtx;
    wtx.nVersion = NAMECOIN_TX_VERSION;
    CScript scriptOwner;
    uint256 hashCommit;
    int nHeight = 0;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        nHeight = pindexBest ? pindexBest->nHeight + 1 : 0;
        if (!IsIDNSCommitActive(nHeight))
            throw JSONRPCError(RPC_MISC_ERROR, "IDNS commit/reveal is not active at this height (activation height unset or not reached); use name_new");
        if (NameActive(vchName))
            throw JSONRPCError(RPC_WALLET_ERROR, "name is active");

        string strErr;
        if (!GetNameOwnerDestination(vchName, fShieldedOwner, scriptOwner, strErr))
            throw JSONRPCError(RPC_WALLET_ERROR, strErr);
        CKey key;
        vector<unsigned char> vchSalt;
        if (!NameOwnerKey(scriptOwner, key) || !NameCommitSalt(key, vchName, vchSalt))
            throw JSONRPCError(RPC_WALLET_ERROR, "owner key is not available");
        hashCommit = NameCommitment(vchName, vchSalt, scriptOwner);

        CScript scriptCommit;
        scriptCommit << OP_NAME_COMMIT << OP_DROP
                     << vector<unsigned char>(hashCommit.begin(), hashCommit.end()) << OP_DROP;
        scriptCommit += scriptOwner;
        vector<pair<CScript, CAmount> > vecSend;
        vecSend.push_back(make_pair(scriptCommit, MIN_TXOUT_AMOUNT));
        if (!SendNameOp(vecSend, CWalletTx(), MIN_TX_FEE, wtx, strErr))
            throw JSONRPCError(RPC_WALLET_ERROR, strErr);
    }

    CTxDestination dest;
    ExtractDestination(scriptOwner, dest);
    Object o;
    o.push_back(Pair("txid", wtx.GetHash().GetHex()));
    o.push_back(Pair("commitment", hashCommit.GetHex()));
    o.push_back(Pair("owner", CBitcoinAddress(dest).ToString()));
    o.push_back(Pair("shielded_owner", fShieldedOwner));
    o.push_back(Pair("reveal_min_depth", GetNameCommitMinDepth()));
    o.push_back(Pair("reveal_window", GetNameCommitWindow()));
    return o;
}

Value name_reveal(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 3 || params.size() > 4)
        throw runtime_error(
            "name_reveal <name> <value> <days> [valueAsFilepath]\n"
            "Registers <name> by opening this wallet's matured commit for it.\n"
            "<days> must be between 1 and 180. Names whose label (after any \"ns:\") is 5 bytes\n"
            "or shorter pay a premium: <=2: 500, 3: 100, 4: 20, 5: 5 INN."
            + HelpRequiringPassphrase());
    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    const vector<unsigned char> vchName = vchFromValue(params[0]);
    vector<unsigned char> vchValue = vchFromValue(params[1]);
    const int nRentalDays = params[2].get_int();
    if (nRentalDays < 1 || nRentalDays > MAX_RENTAL_DAYS)
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           strprintf("<days> must be between 1 and %d", MAX_RENTAL_DAYS));
    if (params.size() > 3 && params[3].get_int() != 0)
    {
        string strErr;
        if (!ReadNameValueFile(GetDataDir(), stringFromVch(vchValue), vchValue, strErr))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);
    }
    string strErr;
    if (!CheckIDnsFamilyValue(vchValue, strErr))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);

    NameTxReturn ret;
    if (IsWalletLocked(ret))
        throw JSONRPCError(ret.err_code, ret.err_msg);

    CWalletTx wtx;
    wtx.nVersion = NAMECOIN_TX_VERSION;
    CScript scriptOwner;
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        const int nHeight = pindexBest ? pindexBest->nHeight + 1 : 0;
        if (!IsIDNSCommitActive(nHeight))
            throw JSONRPCError(RPC_MISC_ERROR, "IDNS commit/reveal is not active at this height (activation height unset or not reached); use name_new");
        if (NameActive(vchName))
            throw JSONRPCError(RPC_WALLET_ERROR, "name_new on an unexpired name");
        if (mapNamePending.count(vchName) && mapNamePending[vchName].size())
            throw JSONRPCError(RPC_WALLET_ERROR, "there are pending operations on that name");

        const CWalletTx* pwtxCommit = NULL;
        vector<unsigned char> vchSalt;
        if (!FindWalletNameCommit(vchName, pwtxCommit, scriptOwner, vchSalt))
            throw JSONRPCError(RPC_WALLET_ERROR, "no unspent commit for this name in the wallet");
        const int nDepth = pwtxCommit->GetDepthInMainChain();
        if (nDepth < GetNameCommitMinDepth())
            throw JSONRPCError(RPC_WALLET_ERROR,
                               strprintf("commit has %d confirmations, needs %d", nDepth, GetNameCommitMinDepth()));
        if (nDepth > GetNameCommitWindow())
            throw JSONRPCError(RPC_WALLET_ERROR, "commit is older than the reveal window; commit again");

        const int64_t nStartHeight = nHeight;
        if (RefuseNameTermWipedByIDNSReset(nStartHeight,
                nStartHeight + NameRentalBlocks(nStartHeight, nRentalDays), ret))
            throw JSONRPCError(ret.err_code, ret.err_msg);

        CScript nameScript;
        if (!createNameScript(nameScript, vchName, vchValue, nRentalDays, OP_NAME_NEW, strErr))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);
        nameScript += scriptOwner;

        vector<pair<CScript, CAmount> > vecSend;
        vecSend.push_back(make_pair(nameScript, MIN_TXOUT_AMOUNT));
        vecSend.push_back(make_pair(NameRevealSaltScript(vchSalt), (CAmount)0));
        const CAmount nFee = GetNameOpFee2(pindexBest, nRentalDays, OP_NAME_NEW, vchName, vchValue) +
                             GetNamePremium(vchName);
        if (!SendNameOp(vecSend, *pwtxCommit, nFee, wtx, strErr))
            throw JSONRPCError(RPC_WALLET_ERROR, strErr);
    }
    CTxDestination dest;
    ExtractDestination(scriptOwner, dest);
    Object o;
    o.push_back(Pair("txid", wtx.GetHash().GetHex()));
    o.push_back(Pair("owner", CBitcoinAddress(dest).ToString()));
    o.push_back(Pair("premium", ValueFromAmount(GetNamePremium(vchName))));
    return o;
}

// Wallet private key bytes for a recipient key; the address must be the wallet's.
static bool RecipientSecretForKey(const CKeyID& keyID, CIDnsRecipientSecret& secret)
{
    CKey key;
    if (!pwalletMain->GetKey(keyID, key))
        return false;
    bool fCompressed = false;
    CSecret s = key.GetSecret(fCompressed);
    const bool fOk = s.size() == 32 && DeriveIDnsRecipientSecret(&s[0], s.size(), secret);
    if (!s.empty())
        OPENSSL_cleanse(&s[0], s.size());
    return fOk;
}

Value name_recipientkey(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw runtime_error(
            "name_recipientkey <address>\n"
            "The idnsrk1 key others use to seal name records to you (X25519 + ML-KEM-768),\n"
            "derived from the private key of <address>, e.g. your Nyx address."
            + HelpRequiringPassphrase());
    CBitcoinAddress address(params[0].get_str());
    CKeyID keyID;
    if (!address.IsValid() || !address.GetKeyID(keyID))
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid address");
    NameTxReturn ret;
    if (IsWalletLocked(ret))
        throw JSONRPCError(ret.err_code, ret.err_msg);
    CIDnsRecipientSecret secret;
    CIDnsRecipientKey key;
    {
        LOCK(pwalletMain->cs_wallet);
        if (!RecipientSecretForKey(keyID, secret) || !GetIDnsRecipientKey(secret, key))
            throw JSONRPCError(RPC_WALLET_ERROR, "address key is not in this wallet");
    }
    return key.ToString();
}

Value name_seal(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 2 || params.size() > 3)
        throw runtime_error(
            "name_seal <name> <plaintext> [recipients]\n"
            "Builds a sealed name value. Without [recipients], an idnsenc1 record anyone who knows\n"
            "<name> can open. With [recipients] (array of idnsrk1 keys, at most 8), an idnsenc1r\n"
            "record only they can open. Pass the result to name_reveal, name_new or name_update.");
    const vector<unsigned char> vchName = vchFromValue(params[0]);
    const string strPlain = params[1].get_str();
    string strValue, strErr;
    if (params.size() > 2)
    {
        vector<CIDnsRecipientKey> vKeys;
        const Array& a = params[2].get_array();
        for (unsigned int i = 0; i < a.size(); i++)
        {
            CIDnsRecipientKey k;
            if (!k.FromString(a[i].get_str(), strErr))
                throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);
            vKeys.push_back(k);
        }
        if (!SealIDnsRecipientRecord(vchName, strPlain, vKeys, strValue, strErr))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);
    }
    else if (!SealIDnsNameRecord(vchName, strPlain, strValue, strErr))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);
    if (strValue.size() > MAX_VALUE_LENGTH)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "sealed value exceeds the name value limit");
    Object o;
    o.push_back(Pair("value", strValue));
    o.push_back(Pair("length", (int)strValue.size()));
    return o;
}

Value name_service_encode(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 3 || params.size() > 4)
        throw runtime_error(
            "name_service_encode <onionhost> <port> <ipfscid> [servicepk]\n"
            "Builds an idnsrv2 descriptor: an onion service, an IPFS CID and an optional 32-byte\n"
            "service key (hex). Pass \"\" for an unused onion or CID; one of them is required.");
    string strValue, strErr;
    if (!BuildIDnsService(params[0].get_str(), params[1].get_int(), params[2].get_str(),
                          params.size() > 3 ? params[3].get_str() : "", strValue, strErr))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);
    Object o;
    o.push_back(Pair("value", strValue));
    o.push_back(Pair("length", (int)strValue.size()));
    return o;
}

// Opens a sealed value for this wallet: under the name, or with the given or any wallet key.
bool OpenIDnsValueForWallet(const vector<unsigned char>& vchName, const string& strValue,
                            const CKeyID* pKeyID, string& strPlainOut, string& strErr)
{
    if (!IsIDnsSealedToRecipients(strValue))
        return OpenIDnsNameRecord(vchName, strValue, strPlainOut, strErr);
    if (!pwalletMain || pwalletMain->IsLocked())
    {
        strErr = "wallet is locked";
        return false;
    }
    set<CKeyID> setKeys;
    if (pKeyID)
        setKeys.insert(*pKeyID);
    else
        pwalletMain->GetKeys(setKeys);
    LOCK(pwalletMain->cs_wallet);
    for (set<CKeyID>::const_iterator it = setKeys.begin(); it != setKeys.end(); ++it)
    {
        CIDnsRecipientSecret secret;
        if (!RecipientSecretForKey(*it, secret))
            continue;
        if (OpenIDnsRecipientRecord(vchName, strValue, secret, strPlainOut, strErr))
            return true;
        if (!strErr.empty())
            return false;
    }
    strErr = "record is not addressed to this wallet";
    return false;
}

Value name_resolve(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 1 || params.size() > 2)
        throw runtime_error(
            "name_resolve <name> [address]\n"
            "Shows a name's value, opening a sealed record when this node can: idnsenc1 with the\n"
            "name, idnsenc1r with [address]'s key or any wallet key.");
    const vector<unsigned char> vchName = vchFromValue(params[0]);
    vector<unsigned char> vchValue;
    {
        LOCK(cs_main);
        if (!GetNameValue(vchName, vchValue, true))
            throw JSONRPCError(RPC_WALLET_ERROR, "name is not active");
    }
    const string strValue = stringFromVch(vchValue);
    if (!IsIDnsSealedFamily(strValue))
        return IDnsValueInfo(stringFromVch(vchName), strValue);

    CKeyID keyID;
    const CKeyID* pKeyID = NULL;
    if (params.size() > 1)
    {
        CBitcoinAddress address(params[1].get_str());
        if (!address.IsValid() || !address.GetKeyID(keyID))
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "invalid address");
        pKeyID = &keyID;
    }
    string strPlain, strErr;
    Object o;
    if (!OpenIDnsValueForWallet(vchName, strValue, pKeyID, strPlain, strErr))
    {
        o.push_back(Pair("name", stringFromVch(vchName)));
        o.push_back(Pair("kind", IsIDnsSealedToRecipients(strValue) ? "sealed-recipients" : "sealed-name"));
        o.push_back(Pair("opened", false));
        o.push_back(Pair("error", strErr));
        return o;
    }
    o = IDnsValueInfo(stringFromVch(vchName), strPlain);
    o.push_back(Pair("sealed", IsIDnsSealedToRecipients(strValue) ? "recipients" : "name"));
    o.push_back(Pair("opened", true));
    return o;
}

Value name_mempool (const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 0)
        throw std::runtime_error (
            "name_mempool\n"
            "\nList pending name transactions in mempool.\n"
            "\nResult:\n"
            "[\n"
            "  {\n"
            "    \"name\": \"xxxx\",            (string) name"
            "    \"txid\": \"xxxx\",            (string) transaction id"
            "    \"time\": xxxxx,               (numeric) transaction time"
            "    \"address\": \"xxxx\",         (string) address to which transaction was sent"
            "    \"address_is_mine\": \"xxxx\", (string) shows \"true\" if this is your address, otherwise not visible"
            "    \"operation\": \"xxxx\",       (string) name operation that was performed in this transaction"
            "    \"days_added\": xxxx,          (numeric) days added to name expiration time, not visible if 0"
            "    \"value\": xxxx,               (numeric) name value in this transaction; not visible when name_delete was used"
            "  }\n"
            "]\n"
        );

    Array res;
    BOOST_FOREACH(const PAIRTYPE(vector<unsigned char>, set<uint256>) &pairPending, mapNamePending)
    {
        string sName = stringFromVch(pairPending.first);
        for (const uint256& hash : pairPending.second)
        {
            if (!mempool.exists(hash))
                continue;

            CTransaction tx = mempool.mapTx[hash];
            NameTxInfo nti;
            if (!DecodeNameTx(tx, nti, true))
                throw JSONRPCError(RPC_DATABASE_ERROR, "failed to decode name transaction");

            Object obj;
            obj.push_back(Pair("name",             sName));
            obj.push_back(Pair("txid",             hash.ToString()));
            obj.push_back(Pair("time",             (boost::int64_t)tx.nTime));
            obj.push_back(Pair("address",          nti.strAddress));
          if (nti.fIsMine)
            obj.push_back(Pair("address_is_mine",  "true"));
            obj.push_back(Pair("operation",        nameFromOp(nti.op)));
          if (nti.op == OP_NAME_UPDATE || nti.op == OP_NAME_NEW)
            obj.push_back(Pair("days_added",       nti.nRentalDays));
          if (nti.op == OP_NAME_UPDATE || nti.op == OP_NAME_NEW)
            obj.push_back(Pair("value",            stringFromVch(nti.vchValue)));

            res.push_back(obj);
        }
    }
    return res;
}

// used for sorting in name_filter by nHeight
bool mycompare2 (const Object &lhs, const Object &rhs)
{
    int pos = 2; //this should exactly match field name position in name_filter

    return lhs[pos].value_.get_int() < rhs[pos].value_.get_int();
}
Value name_filter(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 5)
        throw runtime_error(
                "name_filter [[[[[regexp] maxage=36000] from=0] nb=0] stat]\n"
                "scan and filter names\n"
                "[regexp] : apply [regexp] on names, empty means all names\n"
                "[maxage] : look in last [maxage] blocks\n"
                "[from] : show results from number [from]\n"
                "[nb] : show [nb] results, 0 means all\n"
                "[stats] : show some stats instead of results\n"
                "name_filter \"\" 5 # list names updated in last 5 blocks\n"
                "name_filter \"^id/\" # list all names from the \"id\" namespace\n"
                "name_filter \"^id/\" 36000 0 0 stat # display stats (number of names) on active names from the \"id\" namespace\n"
                );

    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    string strRegexp;
    int nFrom = 0;
    int nNb = 0;
    int nMaxAge = 36000;
    bool fStat = false;
    int nCountFrom = 0;
    int nCountNb = 0;


    if (params.size() > 0)
        strRegexp = params[0].get_str();

    if (params.size() > 1)
        nMaxAge = params[1].get_int();

    if (params.size() > 2)
        nFrom = params[2].get_int();

    if (params.size() > 3)
        nNb = params[3].get_int();

    if (params.size() > 4)
        fStat = (params[4].get_str() == "stat" ? true : false);


    CNameDB dbName("r");
    vector<Object> oRes;

    vector<unsigned char> vchName;
    vector<pair<vector<unsigned char>, pair<CNameIndex,int> > > nameScan;
    if (!dbName.ScanNames(vchName, 100000000, nameScan))
        throw JSONRPCError(RPC_WALLET_ERROR, "scan failed");

    // compile regex once
    using namespace boost::xpressive;
    smatch nameparts;
    sregex cregex = sregex::compile(strRegexp);

    pair<vector<unsigned char>, pair<CNameIndex,int> > pairScan;
    BOOST_FOREACH(pairScan, nameScan)
    {
        string name = stringFromVch(pairScan.first);

        // regexp
        if(strRegexp != "" && !regex_search(name, nameparts, cregex))
            continue;

        CNameIndex txName = pairScan.second.first;

        CNameRecord nameRec;
        if (!dbName.ReadName(pairScan.first, nameRec))
            continue;

        // max age
        int nHeight = nameRec.vtxPos[nameRec.nLastActiveChainIndex].nHeight;
        if(nMaxAge != 0 && pindexBest->nHeight - nHeight >= nMaxAge)
            continue;

        // from limits
        nCountFrom++;
        if(nCountFrom < nFrom + 1)
            continue;

        Object oName;
        if (!fStat) {
            oName.push_back(Pair("name", name));

            string value = stringFromVch(txName.vchValue);
            oName.push_back(Pair("value", limitString(value, -1, "\n...(value too large - use name_show to see full value)")));

            oName.push_back(Pair("registered_at", nHeight)); // pos = 2 in comparison function (above name_filter)

            int nExpiresIn = nameRec.nExpiresAt - pindexBest->nHeight;
            oName.push_back(Pair("expires_in", nExpiresIn));
            if (nExpiresIn <= 0)
                oName.push_back(Pair("expired", true));
        }
        oRes.push_back(oName);

        nCountNb++;
        // nb limits
        if(nNb > 0 && nCountNb >= nNb)
            break;
    }

    Array oRes2;
    if (!fStat)
    {
        std::sort(oRes.begin(), oRes.end(), mycompare2); //sort by nHeight
        BOOST_FOREACH(const Object& res, oRes)
            oRes2.push_back(res);
    }
    else
    {
        Object oStat;
        oStat.push_back(Pair("blocks",    (int)nBestHeight));
        oStat.push_back(Pair("count",     (int)oRes.size()));
        //oStat.push_back(Pair("sha256sum", SHA256(oRes), true));
        return oStat;
    }

    return oRes2;
}

Value name_scan(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 3)
        throw runtime_error(
                "name_scan [start-name] [max-returned] [max-value-length=-1]\n"
                "Scan all names, starting at start-name and returning a maximum number of entries (default 500)\n"
                "You can also control the length of shown value (-1 = full value)\n"
                );

    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    vector<unsigned char> vchName;
    int nMax = 500;
    int mMaxShownValue = 10; // -1 for unlimited values
    if (params.size() > 0)
    {
        vchName = vchFromValue(params[0]);
    }

    if (params.size() > 1)
    {
        Value vMax = params[1];
        ConvertTo<double>(vMax);
        nMax = (int)vMax.get_real();
    }

    if (params.size() > 2)
    {
        Value vMax = params[2];
        ConvertTo<double>(vMax);
        mMaxShownValue = (int)vMax.get_real();
    }

    CNameDB dbName("r");
    Array oRes;

    vector<pair<vector<unsigned char>, pair<CNameIndex,int> > > nameScan;
    if (!dbName.ScanNames(vchName, nMax, nameScan))
        throw JSONRPCError(RPC_WALLET_ERROR, "scan failed");

    pair<vector<unsigned char>, pair<CNameIndex,int> > pairScan;
    BOOST_FOREACH(pairScan, nameScan)
    {
        Object oName;
        string name = stringFromVch(pairScan.first);
        oName.push_back(Pair("name", name));

        CNameIndex txName = pairScan.second.first;
        int nExpiresAt    = pairScan.second.second;
        vector<unsigned char> vchValue = txName.vchValue;

        string value = stringFromVch(vchValue);
        oName.push_back(Pair("value", limitString(value, mMaxShownValue, "\n...(value redacted - use name_show to see full value)")));
        oName.push_back(Pair("expires_in", nExpiresAt - pindexBest->nHeight));
        if (nExpiresAt - pindexBest->nHeight <= 0)
            oName.push_back(Pair("expired", true));

        oRes.push_back(oName);
    }

    return oRes;
}

Value name_count(const Array& params, bool fHelp)
{
    if (fHelp || params.size() > 0)
        throw runtime_error(
                "name_count\n"
                "Scan all names and return the current total count\n"
                );

    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    vector<unsigned char> vchName;
    int nMax = 100000000; // Maximum names to scan -1 for unlimited

    CNameDB dbName("r");

    vector<pair<vector<unsigned char>, pair<CNameIndex,int> > > nameScan;
    if (!dbName.ScanNames(vchName, nMax, nameScan))
        throw JSONRPCError(RPC_WALLET_ERROR, "count scan failed");

    //Object oNameCount;
    int nCount = 0;
    pair<vector<unsigned char>, pair<CNameIndex,int> > pairScan;
    BOOST_FOREACH(pairScan, nameScan)
    {
        nCount++;
    }
    //oNameCount.push_back(Pair("count", nCount));
    return nCount;
}

bool createNameScript(CScript& nameScript, const vector<unsigned char> &vchName, const vector<unsigned char> &vchValue, int nRentalDays, int op, string& err_msg)
{
    if (op == OP_NAME_DELETE)
    {
        nameScript << op << OP_DROP << vchName << OP_DROP;
        return true;
    }


    {
        NameTxInfo nti(vchName, vchValue, nRentalDays, op, -1, err_msg);
        if (!checkNameValues(nti))
        {
            err_msg = nti.err_msg;
            return false;
        }
    }

    // Creation always carries the current term bound; a longer term would not
    // be indexable once mined.
    if (nRentalDays > MAX_RENTAL_DAYS)
    {
        err_msg = strprintf("rental days must not exceed %d.\n", MAX_RENTAL_DAYS);
        return false;
    }

    vector<unsigned char> vchRentalDays = CBigNum(nRentalDays).getvch();

    //add name and rental days
    nameScript << op << OP_DROP << vchName << vchRentalDays << OP_2DROP;

    // split value in 520 bytes chunks and add it to script
    {
        unsigned int nChunks = ceil(vchValue.size() / 520.0);

        for (unsigned int i = 0; i < nChunks; i++)
        {   // insert data
            vector<unsigned char>::const_iterator sliceBegin = vchValue.begin() + i*520;
            vector<unsigned char>::const_iterator sliceEnd = min(vchValue.begin() + (i+1)*520, vchValue.end());
            vector<unsigned char> vchSubValue(sliceBegin, sliceEnd);
            nameScript << vchSubValue;
        }

            //insert end markers
        for (unsigned int i = 0; i < nChunks / 2; i++)
            nameScript << OP_2DROP;
        if (nChunks % 2 != 0)
            nameScript << OP_DROP;
    }
    return true;
}

bool IsWalletLocked(NameTxReturn& ret)
{
    if (pwalletMain->IsLocked())
    {
        ret.err_code = RPC_WALLET_UNLOCK_NEEDED;
        ret.err_msg = "Error: Please enter the wallet passphrase with walletpassphrase first.";
        return true;
    }
    if (fWalletUnlockStakingOnly)
    {
        ret.err_code = RPC_WALLET_UNLOCK_NEEDED;
        ret.err_msg = "Error: Wallet unlocked for block staking only, unable to create transaction.";
        return true;
    }
    return false;
}

bool ReadNameValueFile(const boost::filesystem::path& dataDir, const std::string& strPath,
                       std::vector<unsigned char>& vchOut, std::string& strErr)
{
    namespace fs = boost::filesystem;
    const fs::path rel(strPath);
    if (strPath.empty() || rel.is_absolute() || rel.has_root_path())
    {
        strErr = "value file must be a relative path inside <datadir>/" NAME_VALUE_DIR;
        return false;
    }
    boost::system::error_code ec;
    const fs::path base = fs::canonical(dataDir / NAME_VALUE_DIR, ec);
    if (ec)
    {
        strErr = "<datadir>/" NAME_VALUE_DIR " does not exist";
        return false;
    }
    const fs::path file = fs::canonical(base / rel, ec);
    if (ec || !fs::is_regular_file(file, ec))
    {
        strErr = "value file not found";
        return false;
    }
    // Symlinks and ".." are resolved above, so a prefix check confines the read.
    fs::path::const_iterator itBase = base.begin(), itFile = file.begin();
    bool fInside = true;
    for (; itBase != base.end(); ++itBase, ++itFile)
        if (itFile == file.end() || *itBase != *itFile)
        {
            fInside = false;
            break;
        }
    if (!fInside || itFile == file.end())
    {
        strErr = "value file must be inside <datadir>/" NAME_VALUE_DIR;
        return false;
    }
    std::ifstream ifs(file.string().c_str(), std::ios::binary | std::ios::ate);
    if (!ifs)
    {
        strErr = "failed to open file";
        return false;
    }
    const std::streamoff nSize = ifs.tellg();
    if (nSize < 0 || nSize > (std::streamoff)MAX_VALUE_LENGTH)
    {
        strErr = "file is larger than maximum allowed size";
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    vchOut.assign((size_t)nSize, 0);
    if (nSize > 0 && !ifs.read(reinterpret_cast<char*>(&vchOut[0]), nSize))
    {
        strErr = "failed to read file";
        return false;
    }
    return true;
}

Value name_new(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 3 || params.size() > 5)
        throw runtime_error(
                "name_new <name> <value> <days> [address] [valueAsFilepath]\n"
                "Creates new key->value pair which expires after specified number of days.\n"
                "<days> must be between 1 and 180 (six months).\n"
                "Refused if the IDNS reset would expire the name before the term ends; start with -allowwipednames to override.\n"
                "[address] to register the name to\n"
                "From the 5.2.0.5 fork registration is name_commit then name_reveal.\n"
                "If [valueAsFilepath] is non-zero, <value> names a file inside <datadir>/namevalues whose bytes become the value\n"
                "Cost is 0.9 INN To TX Fees and 0.1 To Name Registration."
                + HelpRequiringPassphrase());

    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    vector<unsigned char> vchName = vchFromValue(params[0]);
    vector<unsigned char> vchValue = vchFromValue(params[1]);
    int nRentalDays = params[2].get_int();
    if (nRentalDays < 1 || nRentalDays > MAX_RENTAL_DAYS)
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           strprintf("<days> must be between 1 and %d", MAX_RENTAL_DAYS));
    string strAddress = "";
    if (params.size() > 3)
        strAddress = params[3].get_str();

    bool fValueAsFilepath = false;
    if (params.size() > 4)
        fValueAsFilepath = (params[4].get_int() != 0);

    if (fValueAsFilepath)
    {
        string strErr;
        if (!ReadNameValueFile(GetDataDir(), stringFromVch(vchValue), vchValue, strErr))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);
    }

    string strFamilyErr;
    if (!CheckIDnsFamilyValue(vchValue, strFamilyErr))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strFamilyErr);

    NameTxReturn ret = name_new(vchName, vchValue, nRentalDays, strAddress);
    if (!ret.ok)
        throw JSONRPCError(ret.err_code, ret.err_msg);
    return ret.hex.GetHex();
}

// Allocation for name operations without an explicit destination. fAllowReuse is false,
// so it never falls back to the wallet's default key (a shared holding address).
bool GetNameDestinationKey(CPubKey& pubkeyOut)
{
    return pwalletMain->GetKeyFromPool(pubkeyOut, false);
}

NameTxReturn name_new(const vector<unsigned char> &vchName,
              const vector<unsigned char> &vchValue,
              const int nRentalDays, string strAddress)
{
    NameTxReturn ret;
    ret.err_code = RPC_INTERNAL_ERROR; //default value
    ret.ok = false;

    if (IsWalletLocked(ret))
        return ret;

    CWalletTx wtx;
    wtx.nVersion = NAMECOIN_TX_VERSION;

    //wtx.mapValue["comment"] = "New Name";
    std::string sNarr = "";
    //wtx.mapValue["to"] = "IDNS";

    stringstream ss;
    CScript scriptPubKey;

    {
        LOCK2(cs_main, pwalletMain->cs_wallet);

        if (mapNamePending.count(vchName) && mapNamePending[vchName].size())
        {
            ss << "there are " << mapNamePending[vchName].size() <<
                  " pending operations on that name, including " <<
                  mapNamePending[vchName].begin()->GetHex().c_str();
            ret.err_msg = ss.str();
            return ret;
        }

        if (NameActive(vchName))
        {
            ret.err_msg = "name_new on an unexpired name";
            return ret;
        }

        if (IsIDNSCommitActive(pindexBest ? pindexBest->nHeight + 1 : 0))
        {
            ret.err_code = RPC_MISC_ERROR;
            ret.err_msg = "registration is commit/reveal from this height: use name_commit, then name_reveal";
            return ret;
        }

        // Earliest height this registration can confirm at, which is also the
        // height its term is measured from.
        const int64_t nStartHeight = pindexBest ? pindexBest->nHeight + 1 : 0;
        if (RefuseNameTermWipedByIDNSReset(
                nStartHeight,
                nStartHeight + NameRentalBlocks(nStartHeight, nRentalDays),
                ret))
            return ret;

        CWalletTx wtxIn = CWalletTx();

        CScript nameScript;
        if (!createNameScript(nameScript, vchName, vchValue, nRentalDays, OP_NAME_NEW, ret.err_msg))
            return ret;

        // add destination to namescript
        if (strAddress != "")
        {
            CBitcoinAddress address(strAddress);
            if (!address.IsValid())
            {
                ret.err_code = RPC_INVALID_ADDRESS_OR_KEY;
                ret.err_msg = "Innova address is invalid";
                return ret;
            }
            scriptPubKey = GetScriptForDestination(address.Get());
        } else {
            CPubKey vchPubKey;
            if(!GetNameDestinationKey(vchPubKey))
            {
                ret.err_msg = "failed to get key from pool";
                return ret;
            }
            scriptPubKey = GetScriptForDestination(vchPubKey.GetID());
        }

        nameScript += scriptPubKey;
		  //std::string strError = "CreateNameTransaction() failed.";
        CReserveKey reservekey(pwalletMain);
        int64_t nFeeRequired;

        // CBitcoinAddress address = CBitcoinAddress(vchPubKey.GetID());
        // nameScript.SetDestination(address);

        //int64_t prevFee = nTransactionFee;
        //nTransactionFee = GetNameOpFee(pindexBest, nRentalDays, OP_NAME_NEW, vchName, vchValue);
        //std::string strError = pwalletMain->SendMoney(nameScript, CENT, sNarr, wtx, false);

        CAmount nameFee = GetNameOpFee2(pindexBest, nRentalDays, OP_NAME_NEW, vchName, vchValue);
        vector<pair<CScript, CAmount> > vecSend;
        vecSend.push_back(make_pair(nameScript, MIN_TXOUT_AMOUNT));
        if (!SendNameOp(vecSend, wtxIn, nameFee, wtx, ret.err_msg))
        {
            ret.err_code = RPC_WALLET_ERROR;
            return ret;
        }
        // std::string strError = pwalletMain->SendMoneyToDestination(address.Get(), CENT, sNarr, wtx);
        //string strError = pwalletMain->CreateTransaction(nameScript, CENT, sNarr, wtx, reservekey, nFeeRequired, nullptr);
        //nTransactionFee = prevFee;

        // if (!pwalletMain->CreateTransaction(nameScript, CENT, sNarr, wtx, reservekey, nFeeRequired, nullptr)) {
        //     if (CENT + nFeeRequired > pwalletMain->GetBalance())
        //         strError = "Error: This transaction requires a transaction fee of at least " + FormatMoney(nFeeRequired) + " because of its amount, complexity, or use of recently received funds!";
        //     LogPrintf("name_new() : %s\n", strError);
        //     throw JSONRPCError(RPC_WALLET_ERROR, strError);
        // }
        // if (!pwalletMain->CommitTransaction(wtx, reservekey))
        //     throw JSONRPCError(RPC_WALLET_ERROR, "Error: The transaction was rejected! This might happen if some of the coins in your wallet were already spent, such as if you used a copy of wallet.dat and coins were spent in the copy but not marked as spent here.");


        // if (strError != "")
        // {
        //     ret.err_code = RPC_WALLET_ERROR;
        //     ret.err_msg = strError;
        //     return ret;
        // }
    }

    //success! collect info and return
    CTxDestination address;
    if (ExtractDestination(scriptPubKey, address))
    {
        ret.address = CBitcoinAddress(address).ToString();
    }
    ret.hex = wtx.GetHash(); //wtx.GetHash().GetHex();
    ret.ok = true;
    return ret;
}

Value name_update(const Array& params, bool fHelp)
{
    if (fHelp || params.size() < 3 || params.size() > 5)
        throw runtime_error(
                "name_update <name> <value> <days> [toaddress] [valueAsFilepath]\n"
                "Update name and value, add days to expiration time and transfer a name to diffrent address.\n"
                "[toaddress] \"shielded\" moves the name to a key derived from the IV5 shielded seed.\n"
                "<days> must be between 0 and 180 (six months).\n"
                "Refused if the IDNS reset would expire the name before the extended term ends; start with -allowwipednames to override.\n"
                "If [valueAsFilepath] is non-zero, <value> names a file inside <datadir>/namevalues whose bytes become the value."
                + HelpRequiringPassphrase());

    if (!IsSynchronized())
        throw runtime_error("Blockchain is still downloading - wait until it is done.");

    vector<unsigned char> vchName = vchFromValue(params[0]);
    vector<unsigned char> vchValue = vchFromValue(params[1]);
    int nRentalDays = params[2].get_int();
    if (nRentalDays < 0 || nRentalDays > MAX_RENTAL_DAYS)
        throw JSONRPCError(RPC_INVALID_PARAMETER,
                           strprintf("<days> must be between 0 and %d", MAX_RENTAL_DAYS));
    string strAddress = "";
    if (params.size() > 3)
        strAddress = params[3].get_str();

    bool fValueAsFilepath = false;
    if (params.size() > 4)
        fValueAsFilepath = (params[4].get_int() != 0);

    if (fValueAsFilepath)
    {
        string strErr;
        if (!ReadNameValueFile(GetDataDir(), stringFromVch(vchValue), vchValue, strErr))
            throw JSONRPCError(RPC_INVALID_PARAMETER, strErr);
    }

    string strFamilyErr;
    if (!CheckIDnsFamilyValue(vchValue, strFamilyErr))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strFamilyErr);

    NameTxReturn ret = name_update(vchName, vchValue, nRentalDays, strAddress);
    if (!ret.ok)
        throw JSONRPCError(ret.err_code, ret.err_msg);
    return ret.hex.GetHex();
}

NameTxReturn name_update(const vector<unsigned char> &vchName,
              const vector<unsigned char> &vchValue,
              const int nRentalDays,
              string strAddress)
{
    NameTxReturn ret;
    ret.err_code = RPC_INTERNAL_ERROR; //default value
    ret.ok = false;

    if (IsWalletLocked(ret))
        return ret;

    CWalletTx wtx;
    wtx.nVersion = NAMECOIN_TX_VERSION;

    stringstream ss;
    CScript scriptPubKey;

    {
    //4 checks - pending operations, name exist?, name is yours?, name expired?
        LOCK2(cs_main, pwalletMain->cs_wallet);

        if (mapNamePending.count(vchName) && mapNamePending[vchName].size())
        {
            ss << "there are " << mapNamePending[vchName].size() <<
                  " pending operations on that name, including " <<
                  mapNamePending[vchName].begin()->GetHex().c_str();
            ret.err_msg = ss.str();
            return ret;
        }

        CNameDB dbName("r");
        CTransaction tx; //we need to select last input
        if (!GetLastTxOfName(dbName, vchName, tx))
        {
            ret.err_msg = "could not find a tx with this name";
            return ret;
        }

        uint256 wtxInHash = tx.GetHash();
        if (!pwalletMain->mapWallet.count(wtxInHash))
        {
            ss << "this name is not in your wallet: " << wtxInHash.GetHex().c_str();
            ret.err_msg = ss.str();
            return ret;
        }
        else
        {
            CWalletTx& wtxIn = pwalletMain->mapWallet[wtxInHash];
            int nTxOut = IndexOfNameOutput(wtxIn);

            if (!hooks->IsMine(wtxIn.vout[nTxOut]))
            {
                ss << "this name is not yours: " << wtxInHash.GetHex().c_str();
                ret.err_msg = ss.str();
                return ret;
            }

            // check if prev output is spent
            {
                CTxDB txdb("r");
                CTxIndex txindex;

                if (!txdb.ReadTxIndex(wtxIn.GetHash(), txindex) ||
                    !txindex.vSpent[nTxOut].IsNull())
                {
                    ss << "Last tx of this name was spent by non-name tx. This means that this name cannot be updated anymore - you will have to wait until it expires:\n"
                       << wtxInHash.GetHex().c_str();
                    ret.err_msg = ss.str();
                    return ret;
                }
            }

            if (!NameActive(dbName, vchName))
            {
                ret.err_msg = "name_update on an expired name";
                return ret;
            }

            // An update extends the running expiry of the existing chain, and
            // the reset keys off that chain's registration height, so an update
            // to a pre-reset name buys time the reset already wipes.
            CNameRecord nameRecReset;
            int64_t nRegistrationHeight = 0;
            if (dbName.ReadName(vchName, nameRecReset) &&
                NameRegistrationHeight(nameRecReset, nRegistrationHeight) &&
                RefuseNameTermWipedByIDNSReset(
                    nRegistrationHeight,
                    (int64_t)nameRecReset.nExpiresAt +
                        NameRentalBlocks(nameRecReset.nExpiresAt, nRentalDays),
                    ret))
                return ret;
        }

    //form script and send
        if (strAddress == "shielded")
        {
            if (!GetNameOwnerDestination(vchName, true, scriptPubKey, ret.err_msg))
                return ret;
        }
        else if (strAddress != "")
        {
            CBitcoinAddress address(strAddress);
            if (!address.IsValid())
            {
                ret.err_code = RPC_INVALID_ADDRESS_OR_KEY;
                ret.err_msg = "Innova address is invalid";
                return ret;
            }
            scriptPubKey.SetDestination(address.Get());
        }
        else
        {
            CPubKey vchPubKey;
            if(!GetNameDestinationKey(vchPubKey))
            {
                ret.err_msg = "failed to get key from pool";
                return ret;
            }
            scriptPubKey.SetDestination(vchPubKey.GetID());
        }

        CScript nameScript;
        if (!createNameScript(nameScript, vchName, vchValue, nRentalDays, OP_NAME_UPDATE, ret.err_msg))
            return ret;

        nameScript += scriptPubKey;

        CWalletTx& wtxIn = pwalletMain->mapWallet[wtxInHash];

        vector<pair<CScript, CAmount> > vecSend;
        vecSend.push_back(make_pair(nameScript, CENT));
        if (!SendNameOp(vecSend, wtxIn,
                        GetNameOpFee(pindexBest, nRentalDays, OP_NAME_UPDATE, vchName, vchValue),
                        wtx, ret.err_msg))
        {
            ret.err_code = RPC_WALLET_ERROR;
            return ret;
        }
    }

    //success! collect info and return
    CTxDestination address;
    ret.address = "";
    if (ExtractDestination(scriptPubKey, address))
    {
        ret.address = CBitcoinAddress(address).ToString();
    }
    ret.hex = wtx.GetHash();
    ret.ok = true;
    return ret;
}

Value name_delete(const Array& params, bool fHelp)
{
    if (fHelp || params.size() != 1)
        throw runtime_error(
                "name_delete <name>\nDelete a name if you own it. Others may do name_new after this command."
                + HelpRequiringPassphrase());

    if (!IsSynchronized())
        throw runtime_error("Innova is still downloading - wait until it is done.");

    vector<unsigned char> vchName = vchFromValue(params[0]);

    NameTxReturn ret = name_delete(vchName);
    if (!ret.ok)
        throw JSONRPCError(ret.err_code, ret.err_msg);
    return ret.hex.GetHex();

}

NameTxReturn name_delete(const vector<unsigned char> &vchName)
{
    NameTxReturn ret;
    ret.err_code = RPC_INTERNAL_ERROR; //default value
    ret.ok = false;

    if (IsWalletLocked(ret))
        return ret;

    CWalletTx wtx;
    wtx.nVersion = NAMECOIN_TX_VERSION;

    stringstream ss;
    CScript scriptPubKey;

    {
    //4 checks - pending operations, name exist?, name is yours?, name expired?
        LOCK2(cs_main, pwalletMain->cs_wallet);

        if (mapNamePending.count(vchName) && mapNamePending[vchName].size())
        {
            ss << "there are " << mapNamePending[vchName].size() <<
                  " pending operations on that name, including " <<
                  mapNamePending[vchName].begin()->GetHex().c_str();
            ret.err_msg = ss.str();
            return ret;
        }

        CNameDB dbName("r");
        CTransaction tx; //we need to select last input
        if (!GetLastTxOfName(dbName, vchName, tx))
        {
            ret.err_msg = "could not find a tx with this name";
            return ret;
        }

        uint256 wtxInHash = tx.GetHash();
        if (!pwalletMain->mapWallet.count(wtxInHash))
        {
            ss << "this tx is not in your wallet: " << wtxInHash.GetHex().c_str();
            ret.err_msg = ss.str();
            return ret;
        }
        else
        {
            CWalletTx& wtxIn = pwalletMain->mapWallet[wtxInHash];
            int nTxOut = IndexOfNameOutput(wtxIn);

            if (!hooks->IsMine(wtxIn.vout[nTxOut]))
            {
                ss << "this name is not yours: " << wtxInHash.GetHex().c_str();
                ret.err_msg = ss.str();
                return ret;
            }

            // check if prev output is spent
            {
                CTxDB txdb("r");
                CTxIndex txindex;

                if (!txdb.ReadTxIndex(wtxIn.GetHash(), txindex) ||
                    !txindex.vSpent[nTxOut].IsNull())
                {
                    ss << "Last tx of this name was spent by non-namecoin tx. This means that this name cannot be updated anymore - you will have to wait until it expires:\n"
                       << wtxInHash.GetHex().c_str();
                    ret.err_msg = ss.str();
                    return ret;
                }
            }

            if (!NameActive(dbName, vchName))
            {
                ret.err_msg = "name_delete on an expired name";
                return ret;
            }
        }

    //form script and send
        CPubKey vchPubKey;
        if(!GetNameDestinationKey(vchPubKey))
        {
            ret.err_msg = "failed to get key from pool";
            return ret;
        }
        scriptPubKey.SetDestination(vchPubKey.GetID());

        CScript nameScript;
        {
            vector<unsigned char> vchValue;
            int nDays = 0;
            createNameScript(nameScript, vchName, vchValue, nDays, OP_NAME_DELETE, ret.err_msg); //this should never fail for name_delete
        }

        nameScript += scriptPubKey;

        CWalletTx& wtxIn = pwalletMain->mapWallet[wtxInHash];

        vector<pair<CScript, CAmount> > vecSend;
        vecSend.push_back(make_pair(nameScript, CENT));
        if (!SendNameOp(vecSend, wtxIn, MIN_TX_FEE, wtx, ret.err_msg))
        {
            ret.err_code = RPC_WALLET_ERROR;
            return ret;
        }
    }

    //success! collect info and return
    CTxDestination address;
    ret.address = "";
    if (ExtractDestination(scriptPubKey, address))
    {
        ret.address = CBitcoinAddress(address).ToString();
    }
    ret.hex = wtx.GetHash();
    ret.ok = true;
    return ret;
}

// void createNameIndexFile()
// {
//     printf("Scanning Innova's chain for names to create a fast index...\n");

//     // create empty innovanameindex.dat
//     CNameDB dbName("cr+");

//     // scan blockchain to fill innovanameindex.dat
//     CTxDB txdb("r");
//     CBlockIndex* pindex = pindexGenesisBlock;
//     {
//         LOCK(cs_main);
//         while (pindex)
//         {
//             hooks->ConnectBlock(txdb, pindex);
//             pindex = pindex->pnext;
//         }
//     }
//     printf("Scanned Innova for names successfully!\n");
// }

static CNameIndexCursor MakeNameIndexCursor(const CBlockIndex* pindexTip)
{
    CNameIndexCursor cursor;
    cursor.nSchema = NAMEINDEX_CURSOR_SCHEMA;
    cursor.nResetHeight = FORK_HEIGHT_IDNS_RESET;
    if (pindexTip)
    {
        cursor.nHeight = pindexTip->nHeight;
        cursor.hashBlock = pindexTip->GetBlockHash();
    }
    return cursor;
}

bool CNameDB::ReadCursor(CNameIndexCursor& cursor)
{
    if (!pdb)
        return false;

    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey.reserve(1000);
    ssKey << std::string("nameindex-cursor");
    Dbt datKey(&ssKey[0], ssKey.size());

    // Fixed encoding (three integers and one uint256): read into an exactly-sized buffer
    // so Berkeley DB rejects oversized values without allocating for them.
    const unsigned int nExpectedSize = ::GetSerializeSize(
        CNameIndexCursor(), SER_DISK, CLIENT_VERSION);
    static const unsigned int MAX_NAMEINDEX_CURSOR_SIZE = 64;
    if (nExpectedSize == 0 || nExpectedSize > MAX_NAMEINDEX_CURSOR_SIZE)
    {
        memset(datKey.get_data(), 0, datKey.get_size());
        return false;
    }

    std::vector<unsigned char> vchValue(nExpectedSize);
    Dbt datValue;
    datValue.set_flags(DB_DBT_USERMEM);
    datValue.set_ulen(vchValue.size());
    datValue.set_data(&vchValue[0]);

    const int ret = pdb->get(activeTxn, &datKey, &datValue, 0);
    memset(datKey.get_data(), 0, datKey.get_size());
    if (ret != 0 || datValue.get_data() == NULL ||
        datValue.get_size() != nExpectedSize)
    {
        memset(&vchValue[0], 0, vchValue.size());
        return false;
    }

    bool fDecoded = false;
    try
    {
        CDataStream ssValue((char*)&vchValue[0],
                            (char*)&vchValue[0] + vchValue.size(),
                            SER_DISK, CLIENT_VERSION);
        CNameIndexCursor decoded;
        ssValue >> decoded;
        if (ssValue.empty())
        {
            cursor = decoded;
            fDecoded = true;
        }
    }
    catch (const std::exception&)
    {
    }

    memset(&vchValue[0], 0, vchValue.size());
    return fDecoded;
}

bool CNameDB::ReadEffectProgress(CNameIndexEffectProgress& progress)
{
    if (!pdb)
        return false;

    CDataStream ssKey(SER_DISK, CLIENT_VERSION);
    ssKey.reserve(1000);
    ssKey << std::string("nameindex-effect-progress");
    Dbt datKey(&ssKey[0], ssKey.size());

    const unsigned int nExpectedSize = ::GetSerializeSize(
        CNameIndexEffectProgress(), SER_DISK, CLIENT_VERSION);
    static const unsigned int MAX_NAMEINDEX_EFFECT_PROGRESS_SIZE = 128;
    if (nExpectedSize == 0 ||
        nExpectedSize > MAX_NAMEINDEX_EFFECT_PROGRESS_SIZE)
    {
        memset(datKey.get_data(), 0, datKey.get_size());
        return false;
    }

    std::vector<unsigned char> vchValue(nExpectedSize);
    Dbt datValue;
    datValue.set_flags(DB_DBT_USERMEM);
    datValue.set_ulen(vchValue.size());
    datValue.set_data(&vchValue[0]);

    const int ret = pdb->get(activeTxn, &datKey, &datValue, 0);
    memset(datKey.get_data(), 0, datKey.get_size());
    if (ret != 0 || datValue.get_data() == NULL ||
        datValue.get_size() != nExpectedSize)
    {
        memset(&vchValue[0], 0, vchValue.size());
        return false;
    }

    bool fDecoded = false;
    try
    {
        CDataStream ssValue((char*)&vchValue[0],
                            (char*)&vchValue[0] + vchValue.size(),
                            SER_DISK, CLIENT_VERSION);
        CNameIndexEffectProgress decoded;
        ssValue >> decoded;
        if (ssValue.empty() && decoded.IsValid())
        {
            progress = decoded;
            fDecoded = true;
        }
    }
    catch (const std::exception&)
    {
    }

    memset(&vchValue[0], 0, vchValue.size());
    return fDecoded;
}

namespace
{
bool SameNameIndexEntry(const CNameIndex& a, const CNameIndex& b)
{
    return a.txPos == b.txPos && a.nHeight == b.nHeight &&
           a.op == b.op && a.vchValue == b.vchValue;
}

bool SameNameRecord(const CNameRecord& a, const CNameRecord& b)
{
    if (a.nExpiresAt != b.nExpiresAt ||
        a.nLastActiveChainIndex != b.nLastActiveChainIndex ||
        a.vtxPos.size() != b.vtxPos.size())
        return false;
    for (size_t i = 0; i < a.vtxPos.size(); ++i)
        if (!SameNameIndexEntry(a.vtxPos[i], b.vtxPos[i]))
            return false;
    return true;
}

bool ValidNameEffectRecord(const CNameRecord& record)
{
    if (record.vtxPos.empty() ||
        record.vtxPos.size() > NAMEINDEX_MAX_EFFECT_RECORD_ENTRIES ||
        record.nLastActiveChainIndex < 0 ||
        (size_t)record.nLastActiveChainIndex >= record.vtxPos.size())
        return false;
    for (std::vector<CNameIndex>::const_iterator it = record.vtxPos.begin();
         it != record.vtxPos.end(); ++it)
    {
        if ((it->op != OP_NAME_NEW && it->op != OP_NAME_UPDATE &&
             it->op != OP_NAME_DELETE) ||
            it->vchValue.size() > MAX_VALUE_LENGTH)
            return false;
    }
    return true;
}

bool SameNameEffectState(bool fExistsA, const CNameRecord& a,
                         bool fExistsB, const CNameRecord& b)
{
    if (fExistsA != fExistsB)
        return false;
    return !fExistsA || SameNameRecord(a, b);
}

bool SameNameEffectCursor(const CNameIndexCursor& a,
                          const CNameIndexCursor& b)
{
    return a.nSchema == b.nSchema &&
           a.nResetHeight == b.nResetHeight &&
           a.nHeight == b.nHeight && a.hashBlock == b.hashBlock;
}

bool ValidNameEffectCursor(const CNameIndexCursor& cursor)
{
    if (cursor.nSchema != NAMEINDEX_CURSOR_SCHEMA ||
        cursor.nResetHeight != FORK_HEIGHT_IDNS_RESET ||
        cursor.nHeight < -1)
        return false;
    return cursor.nHeight == -1 ? cursor.hashBlock == 0
                                : cursor.hashBlock != 0;
}

bool ReadCurrentNameEffectState(CNameDB& dbName,
                                const std::vector<unsigned char>& vchName,
                                bool& fExistsOut, CNameRecord& recordOut,
                                std::string& strError)
{
    fExistsOut = dbName.ExistsName(vchName);
    recordOut = CNameRecord();
    if (fExistsOut && !dbName.ReadName(vchName, recordOut))
    {
        strError = "name-index transition encountered an unreadable existing record";
        return false;
    }
    return true;
}


typedef std::map<std::vector<unsigned char>,
                 std::pair<bool, CNameRecord> > NameEffectStateMap;

bool LoadPreparedNameState(CNameDB& dbName, NameEffectStateMap& mapState,
                           const std::vector<unsigned char>& vchName,
                           bool& fExistsOut, CNameRecord& recordOut,
                           std::string& strError)
{
    NameEffectStateMap::const_iterator it = mapState.find(vchName);
    if (it != mapState.end())
    {
        fExistsOut = it->second.first;
        recordOut = it->second.second;
        return true;
    }
    if (!ReadCurrentNameEffectState(dbName, vchName, fExistsOut,
                                    recordOut, strError))
        return false;
    mapState[vchName] = std::make_pair(fExistsOut, recordOut);
    return true;
}

bool ValidateNameIndexSkippedSet(const CBlock& block,
                                 const std::set<uint256>& setDAGSkippedTxs,
                                 std::string& strError)
{
    if (setDAGSkippedTxs.size() > block.vtx.size() ||
        setDAGSkippedTxs.size() > NAMEINDEX_MAX_TRANSITION_EFFECTS)
    {
        strError = "name-index DAG-skipped transaction set exceeds its block bound";
        return false;
    }

    std::set<uint256> setBlockTxs;
    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
        setBlockTxs.insert(it->GetHash());
    for (std::set<uint256>::const_iterator it = setDAGSkippedTxs.begin();
         it != setDAGSkippedTxs.end(); ++it)
    {
        if (!setBlockTxs.count(*it))
        {
            strError = "name-index DAG-skipped transaction is not in its block";
            return false;
        }
    }
    return true;
}

bool CheckCompletedNameTransition(const uint256& hashTransition,
                                  const CNameIndexCursor& cursorAfter,
                                  bool& fCompleteOut,
                                  std::string& strError)
{
    fCompleteOut = false;
    CNameDB dbName("r");
    if (!dbName.HasEffectProgress())
        return true;

    CNameIndexEffectProgress progress;
    if (!dbName.ReadEffectProgress(progress))
    {
        strError = "name-index block transition progress is corrupt or unreadable";
        return false;
    }
    if (progress.hashTransition != hashTransition)
    {
        if (!progress.IsComplete())
        {
            strError = "a different name-index block transition is incomplete";
            return false;
        }
        CNameIndexCursor cursor;
        if (dbName.ReadCursor(cursor) &&
            SameNameEffectCursor(cursor, cursorAfter))
        {
            strError = "a conflicting completed name-index transition targets the same cursor";
            return false;
        }
        return true;
    }
    if (!progress.IsComplete())
    {
        strError = "name-index block transition has partial durable progress";
        return false;
    }

    CNameIndexCursor cursor;
    if (!dbName.ReadCursor(cursor) ||
        !SameNameEffectCursor(cursor, cursorAfter))
    {
        strError = "completed name-index block transition cursor does not match";
        return false;
    }
    fCompleteOut = true;
    return true;
}
} // namespace

uint256 ComputeNameIndexTransitionEffectIdentity(
    const uint256& hashTransition, uint32_t nEffect,
    uint32_t nEffectCount, const CNameIndexTransitionEffect& effect,
    const CNameIndexCursor& cursorAfter)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova name-index transition effect v1");
    ss << hashTransition;
    ss << nEffect;
    ss << nEffectCount;
    ss << (unsigned char)(effect.fConnect ? 1 : 0);
    ss << effect.hashSourceTx;
    ss << effect.vchName;
    ss << (unsigned char)(effect.fBeforeExists ? 1 : 0);
    if (effect.fBeforeExists)
        ss << effect.before;
    ss << (unsigned char)(effect.fAfterExists ? 1 : 0);
    if (effect.fAfterExists)
        ss << effect.after;
    ss << cursorAfter.nSchema;
    ss << cursorAfter.nResetHeight;
    ss << cursorAfter.nHeight;
    ss << cursorAfter.hashBlock;
    return ss.GetHash();
}

uint256 ComputeNameIndexBlockTransitionIdentity(
    bool fConnect, const uint256& hashBlock,
    const CNameIndexCursor& cursorAfter,
    const std::set<uint256>& setDAGSkippedTxs)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("Innova name-index block transition v2");
    ss << (unsigned char)(fConnect ? 1 : 0);
    ss << hashBlock;
    ss << cursorAfter.nSchema;
    ss << cursorAfter.nResetHeight;
    ss << cursorAfter.nHeight;
    ss << cursorAfter.hashBlock;
    ss << (uint32_t)setDAGSkippedTxs.size();
    for (std::set<uint256>::const_iterator it = setDAGSkippedTxs.begin();
         it != setDAGSkippedTxs.end(); ++it)
        ss << *it;
    return ss.GetHash();
}

bool StageNameIndexTransitionEffect(
    CNameDB& dbName, const uint256& hashTransition,
    uint32_t nEffect, uint32_t nEffectCount,
    const CNameIndexTransitionEffect& effect,
    const CNameIndexCursor& cursorAfter,
    bool& fAlreadyAppliedOut, std::string& strError,
    NameIndexEffectFault fault)
{
    fAlreadyAppliedOut = false;
    strError.clear();

    if (!dbName.HasActiveTxn())
    {
        strError = "name-index transition requires a caller-owned transaction";
        return false;
    }
    if (hashTransition == 0 || effect.hashSourceTx == 0 ||
        nEffectCount == 0 ||
        nEffectCount > NAMEINDEX_MAX_TRANSITION_EFFECTS ||
        nEffect >= nEffectCount || effect.vchName.empty() ||
        effect.vchName.size() > MAX_NAME_LENGTH ||
        !ValidNameEffectCursor(cursorAfter) ||
        (effect.fConnect && !effect.fAfterExists) ||
        (!effect.fConnect && !effect.fBeforeExists) ||
        (effect.fBeforeExists && !ValidNameEffectRecord(effect.before)) ||
        (effect.fAfterExists && !ValidNameEffectRecord(effect.after)) ||
        SameNameEffectState(effect.fBeforeExists, effect.before,
                            effect.fAfterExists, effect.after) ||
        fault < NAMEINDEX_EFFECT_FAULT_NONE ||
        fault > NAMEINDEX_EFFECT_FAULT_AFTER_PROGRESS)
    {
        strError = "invalid or unbounded name-index transition effect";
        return false;
    }

    const uint256 hashEffect = ComputeNameIndexTransitionEffectIdentity(
        hashTransition, nEffect, nEffectCount, effect, cursorAfter);
    if (hashEffect == 0)
    {
        strError = "name-index transition produced a zero effect identity";
        return false;
    }

    CNameIndexEffectProgress progress;
    const bool fHaveProgress = dbName.HasEffectProgress();
    if (fHaveProgress && !dbName.ReadEffectProgress(progress))
    {
        strError = "name-index transition progress is corrupt or unreadable";
        return false;
    }

    if (fHaveProgress && progress.hashTransition == hashTransition)
    {
        if (progress.nEffectCount != nEffectCount)
        {
            strError = "name-index transition effect count changed during replay";
            return false;
        }
        if (progress.nNextEffect > nEffect)
        {
            if (progress.nNextEffect == nEffect + 1 &&
                progress.hashLastEffect != hashEffect)
            {
                strError = "name-index transition retry has a conflicting effect identity";
                return false;
            }
            fAlreadyAppliedOut = true;
            return true;
        }
        if (progress.nNextEffect < nEffect)
        {
            strError = "name-index transition effect is out of order";
            return false;
        }
    }
    else if (fHaveProgress)
    {
        if (!progress.IsComplete() || nEffect != 0)
        {
            strError = "a different name-index transition is still incomplete";
            return false;
        }
        progress = CNameIndexEffectProgress();
    }
    else if (nEffect != 0)
    {
        strError = "name-index transition progress is missing before a later effect";
        return false;
    }

    bool fCurrentExists = false;
    CNameRecord current;
    if (!ReadCurrentNameEffectState(dbName, effect.vchName,
                                    fCurrentExists, current, strError))
        return false;

    const bool fMatchesBefore = SameNameEffectState(
        fCurrentExists, current, effect.fBeforeExists, effect.before);
    const bool fMatchesAfter = SameNameEffectState(
        fCurrentExists, current, effect.fAfterExists, effect.after);
    if (!fMatchesBefore && !fMatchesAfter)
    {
        strError = "name-index transition current state matches neither exact endpoint";
        return false;
    }

    if (!fMatchesAfter)
    {
        const bool fMutationOK = effect.fAfterExists
            ? dbName.WriteName(effect.vchName, effect.after)
            : dbName.EraseName(effect.vchName);
        if (!fMutationOK)
        {
            strError = "could not stage the exact name-index transition mutation";
            return false;
        }
    }
    else
    {
        // This covers recovery from a legacy record write which preceded the
        // new progress marker, while still requiring an exact after-state.
        fAlreadyAppliedOut = true;
    }

    if (fault == NAMEINDEX_EFFECT_FAULT_AFTER_MUTATION)
    {
        strError = "injected failure after name-index mutation";
        return false;
    }
    if (!dbName.WriteCursor(cursorAfter))
    {
        strError = "could not stage the name-index transition cursor";
        return false;
    }
    if (fault == NAMEINDEX_EFFECT_FAULT_AFTER_CURSOR)
    {
        strError = "injected failure after name-index cursor";
        return false;
    }

    progress.nSchema = NAMEINDEX_EFFECT_PROGRESS_SCHEMA;
    progress.hashTransition = hashTransition;
    progress.nEffectCount = nEffectCount;
    progress.nNextEffect = nEffect + 1;
    progress.hashLastEffect = hashEffect;
    if (!dbName.WriteEffectProgress(progress))
    {
        strError = "could not stage name-index transition progress";
        return false;
    }
    if (fault == NAMEINDEX_EFFECT_FAULT_AFTER_PROGRESS)
    {
        strError = "injected failure after name-index progress";
        return false;
    }
    return true;
}

bool ApplyPreparedNameIndexTransition(
    const CPreparedNameIndexTransition& prepared,
    bool& fAlreadyAppliedOut, std::string& strError,
    uint32_t nFaultEffect, NameIndexEffectFault fault)
{
    fAlreadyAppliedOut = false;
    strError.clear();
    if (prepared.hashBlock == 0 || prepared.hashTransition == 0 ||
        !ValidNameEffectCursor(prepared.cursorAfter) ||
        prepared.vEffects.size() > NAMEINDEX_MAX_TRANSITION_EFFECTS ||
        prepared.setDAGSkippedTxs.size() > NAMEINDEX_MAX_TRANSITION_EFFECTS ||
        prepared.hashTransition != ComputeNameIndexBlockTransitionIdentity(
            prepared.fConnect, prepared.hashBlock, prepared.cursorAfter,
            prepared.setDAGSkippedTxs) ||
        fault < NAMEINDEX_EFFECT_FAULT_NONE ||
        fault > NAMEINDEX_EFFECT_FAULT_AFTER_PROGRESS ||
        (fault != NAMEINDEX_EFFECT_FAULT_NONE &&
         nFaultEffect >= prepared.vEffects.size()))
    {
        strError = "invalid prepared name-index block transition";
        return false;
    }
    for (std::vector<CNameIndexTransitionEffect>::const_iterator it =
             prepared.vEffects.begin(); it != prepared.vEffects.end(); ++it)
    {
        if (it->fConnect != prepared.fConnect)
        {
            strError = "prepared name-index effect direction conflicts with its block";
            return false;
        }
    }

    try
    {
        if (prepared.fAlreadyComplete)
        {
            bool fStillComplete = false;
            if (!CheckCompletedNameTransition(
                    prepared.hashTransition, prepared.cursorAfter,
                    fStillComplete, strError) || !fStillComplete)
            {
                if (strError.empty())
                    strError = "prepared name-index completion marker disappeared";
                return false;
            }
            fAlreadyAppliedOut = true;
            return true;
        }

        CNameDB dbName("cr+");
        if (!dbName.TxnBegin())
        {
            strError = "could not begin prepared name-index block transaction";
            return false;
        }

        if (prepared.vEffects.empty())
        {
            CNameIndexEffectProgress prior;
            const bool fHavePrior = dbName.HasEffectProgress();
            if (fHavePrior && !dbName.ReadEffectProgress(prior))
            {
                dbName.TxnAbort();
                strError = "name-index no-op transition progress is corrupt";
                return false;
            }
            if (fHavePrior &&
                prior.hashTransition == prepared.hashTransition)
            {
                if (!prior.IsComplete() || prior.nEffectCount != 0)
                {
                    dbName.TxnAbort();
                    strError = "name-index no-op transition progress conflicts";
                    return false;
                }
                CNameIndexCursor cursor;
                if (!dbName.ReadCursor(cursor) ||
                    !SameNameEffectCursor(cursor, prepared.cursorAfter))
                {
                    dbName.TxnAbort();
                    strError = "name-index no-op transition cursor conflicts";
                    return false;
                }
                fAlreadyAppliedOut = true;
                if (!dbName.TxnCommit())
                {
                    strError = "could not close an already-complete no-op name transition";
                    return false;
                }
                return true;
            }
            if (fHavePrior && !prior.IsComplete())
            {
                dbName.TxnAbort();
                strError = "a prior name-index transition is incomplete";
                return false;
            }

            if (!dbName.WriteCursor(prepared.cursorAfter))
            {
                dbName.TxnAbort();
                strError = "could not stage no-op name-index cursor";
                return false;
            }
            CNameIndexEffectProgress complete;
            complete.nSchema = NAMEINDEX_EFFECT_PROGRESS_SCHEMA;
            complete.hashTransition = prepared.hashTransition;
            complete.nEffectCount = 0;
            complete.nNextEffect = 0;
            complete.hashLastEffect = uint256(0);
            if (!dbName.WriteEffectProgress(complete))
            {
                dbName.TxnAbort();
                strError = "could not stage no-op name-index progress";
                return false;
            }
        }
        else
        {
            bool fAllAlreadyApplied = true;
            for (size_t i = 0; i < prepared.vEffects.size(); ++i)
            {
                bool fEffectAlreadyApplied = false;
                const NameIndexEffectFault effectFault =
                    nFaultEffect == i ? fault : NAMEINDEX_EFFECT_FAULT_NONE;
                if (!StageNameIndexTransitionEffect(
                        dbName, prepared.hashTransition, (uint32_t)i,
                        (uint32_t)prepared.vEffects.size(),
                        prepared.vEffects[i], prepared.cursorAfter,
                        fEffectAlreadyApplied, strError, effectFault))
                {
                    dbName.TxnAbort();
                    return false;
                }
                fAllAlreadyApplied = fAllAlreadyApplied &&
                                     fEffectAlreadyApplied;
            }
            fAlreadyAppliedOut = fAllAlreadyApplied;
        }

        if (!dbName.TxnCommit())
        {
            strError = "could not commit prepared name-index block transition";
            return false;
        }

        if (prepared.fConnect && !prepared.vPendingCleanup.empty())
        {
            LOCK(cs_main);
            for (std::vector<std::pair<std::vector<unsigned char>, uint256> >::
                     const_iterator it = prepared.vPendingCleanup.begin();
                 it != prepared.vPendingCleanup.end(); ++it)
            {
                map<std::vector<unsigned char>, set<uint256> >::iterator mi =
                    mapNamePending.find(it->first);
                if (mi == mapNamePending.end())
                    continue;
                mi->second.erase(it->second);
                if (mi->second.empty())
                    mapNamePending.erase(mi);
            }
        }
        return true;
    }
    catch (const std::exception& e)
    {
        strError = strprintf("prepared name-index transition exception: %s",
                             e.what());
        return false;
    }
    catch (...)
    {
        strError = "prepared name-index transition raised an unknown exception";
        return false;
    }
}

bool CommitNameIndexTip(const CBlockIndex* pindexTip, std::string& strError)
{
    strError.clear();
    try
    {
        CNameDB dbName("cr+");
        if (!dbName.TxnBegin())
        {
            strError = "could not begin name-index cursor transaction";
            return false;
        }
        if (!dbName.WriteCursor(MakeNameIndexCursor(pindexTip)))
        {
            dbName.TxnAbort();
            strError = "could not write name-index cursor";
            return false;
        }
        if (!dbName.TxnCommit())
        {
            strError = "could not commit name-index cursor";
            return false;
        }
    }
    catch (const std::exception& e)
    {
        strError = strprintf("could not open/update name index: %s", e.what());
        return false;
    }
    return true;
}

bool ValidateNameIndexTip(const CBlockIndex* pindexTip, std::string& strError)
{
    strError.clear();
    CNameIndexCursor cursor;
    try
    {
        CNameDB dbName("r");
        if (!dbName.ReadCursor(cursor))
        {
            strError = "name-index cursor is missing or unreadable";
            return false;
        }
    }
    catch (const std::exception& e)
    {
        strError = strprintf("could not open/read name index: %s", e.what());
        return false;
    }

    if (cursor.nSchema != NAMEINDEX_CURSOR_SCHEMA)
    {
        strError = strprintf("name-index cursor schema %d does not match required schema %d",
                             cursor.nSchema, NAMEINDEX_CURSOR_SCHEMA);
        return false;
    }
    if (cursor.nResetHeight != FORK_HEIGHT_IDNS_RESET)
    {
        strError = strprintf("name-index cursor reset era %d does not match required era %d",
                             cursor.nResetHeight, FORK_HEIGHT_IDNS_RESET);
        return false;
    }

    const int nExpectedHeight = pindexTip ? pindexTip->nHeight : -1;
    const uint256 hashExpected = pindexTip ? pindexTip->GetBlockHash() : uint256(0);
    if (cursor.nHeight != nExpectedHeight || cursor.hashBlock != hashExpected)
    {
        strError = strprintf("name-index cursor tip %d/%s does not match canonical tip %d/%s",
                             cursor.nHeight,
                             cursor.hashBlock.ToString().substr(0,20).c_str(),
                             nExpectedHeight,
                             hashExpected.ToString().substr(0,20).c_str());
        return false;
    }
    return true;
}

bool ApplyNameIndexRebuildBlock(
    CTxDB& txdb, const CBlock& block, CBlockIndex* pindex,
    std::string& strError)
{
    strError.clear();
    if (!pindex || !pindex->phashBlock ||
        block.GetHash() != pindex->GetBlockHash())
    {
        strError = "name-index rebuild received a mismatched block/index pair";
        return false;
    }

    std::set<uint256> setDAGSkippedTxs;
    if (pindex->nHeight >= FORK_HEIGHT_DAG)
    {
        std::string strActiveSetError;
        const TxDBReadStatus status = txdb.ReadDAGSkippedTxsStatus(
            block, setDAGSkippedTxs, strActiveSetError);
        if (status != TXDB_READ_FOUND)
        {
            strError = strprintf(
                "name-index rebuild exact DAG active set is %s at height %d%s%s",
                status == TXDB_READ_NOT_FOUND ? "missing" : "corrupt",
                pindex->nHeight,
                strActiveSetError.empty() ? "" : ": ",
                strActiveSetError.c_str());
            return false;
        }
    }

    return ApplyNameIndexConnectBlock(
        txdb, pindex, setDAGSkippedTxs, strError);
}

bool createNameIndexFile()
{
    printf("Scanning Innova blockchain for names to create a fast index...\n");

    LOCK(cs_main);

    CBlockIndex* const pindexTip = pindexBest;
    const int nMaxHeight = pindexTip ? pindexTip->nHeight : -1;
    int nReportDone = 0;

    // Pre-reset blocks may be skipped only once the chain has passed the reset height,
    // or a rebuilt index would differ from a continuously connected one.
    int nStartHeight = RELEASE_HEIGHT;
    if (FORK_HEIGHT_IDNS_RESET > nStartHeight &&
        nMaxHeight >= FORK_HEIGHT_IDNS_RESET)
    {
        nStartHeight = FORK_HEIGHT_IDNS_RESET;
        printf("IDNS reset active: scanning names from height %d (skipping pre-reset names)\n",
               nStartHeight);
    }

    try
    {
        // Ensure the replacement DB exists even if the active chain has not
        // reached the name release height.  Its recovery cursor is written only
        // after the strict scan completes below.
        CNameDB dbName("cr+");
    }
    catch (const std::exception& e)
    {
        return error("createNameIndexFile() : could not create name index: %s", e.what());
    }

    CTxDB txdb("r");
    CLazyCheckpoint lazyCheckpoint;

    for (int nHeight = nStartHeight; nHeight <= nMaxHeight; ++nHeight)
    {
        const int nPercentageDone = nMaxHeight > 0
            ? (100 * nHeight / nMaxHeight) : 100;
        if (nReportDone < nPercentageDone / 10)
        {
            printf("[%d%%]...\n", nPercentageDone);
            nReportDone = nPercentageDone / 10;
        }

        CBlockIndex* pindex = FindBlockByHeight(nHeight);
        if (!pindex || pindex->nHeight != nHeight)
            return error("createNameIndexFile() : canonical block index missing at height %d",
                         nHeight);

        CBlock block;
        if (!block.ReadFromDisk(pindex, true) ||
            block.GetHash() != pindex->GetBlockHash())
            return error("createNameIndexFile() : canonical block data missing/corrupt at height %d",
                         nHeight);

        std::string strRebuildError;
        if (!ApplyNameIndexRebuildBlock(
                txdb, block, pindex, strRebuildError))
            return error("createNameIndexFile() : name rebuild failed at height %d: %s",
                         nHeight, strRebuildError.c_str());
    }

    std::string strCursorError;
    if (!CommitNameIndexTip(pindexTip, strCursorError))
        return error("createNameIndexFile() : strict scan completed but cursor commit failed: %s",
                     strCursorError.c_str());

    return true;
}

// Blocks past the cursor had no name effects, so replay from it.
bool CatchUpNameIndex(CBlockIndex* pindexTip, std::string& strError)
{
    strError.clear();
    CNameIndexCursor cursor;
    try
    {
        CNameDB dbName("r");
        if (!dbName.ReadCursor(cursor))
        {
            strError = "name-index cursor is missing or unreadable";
            return false;
        }
    }
    catch (const std::exception& e)
    {
        strError = strprintf("could not open/read name index: %s", e.what());
        return false;
    }

    LOCK(cs_main);
    if (!pindexTip || cursor.nSchema != NAMEINDEX_CURSOR_SCHEMA ||
        cursor.nResetHeight != FORK_HEIGHT_IDNS_RESET ||
        cursor.nHeight > pindexTip->nHeight ||
        (cursor.nHeight < FORK_HEIGHT_IDNS_RESET && pindexTip->nHeight >= FORK_HEIGHT_IDNS_RESET))
    {
        strError = "name-index cursor cannot be caught up";
        return false;
    }
    CBlockIndex* pindexCursor = FindBlockByHeight(cursor.nHeight);
    if (!pindexCursor || pindexCursor->GetBlockHash() != cursor.hashBlock)
    {
        strError = "name-index cursor is not on the canonical chain";
        return false;
    }

    printf("Name index cursor at %d, catching up to %d\n", cursor.nHeight, pindexTip->nHeight);
    CTxDB txdb("r");
    CLazyCheckpoint lazyCheckpoint;
    for (int nHeight = cursor.nHeight + 1; nHeight <= pindexTip->nHeight; ++nHeight)
    {
        CBlockIndex* pindex = FindBlockByHeight(nHeight);
        CBlock block;
        if (!pindex || !block.ReadFromDisk(pindex, true) ||
            block.GetHash() != pindex->GetBlockHash())
        {
            strError = strprintf("canonical block missing/corrupt at height %d", nHeight);
            return false;
        }
        if (nHeight >= RELEASE_HEIGHT &&
            !ApplyNameIndexRebuildBlock(txdb, block, pindex, strError))
            return false;
    }
    return CommitNameIndexTip(pindexTip, strError);
}

// Check that the last entry in name history matches the given tx pos
bool CheckNameTxPos(const vector<CNameIndex> &vtxPos, const CDiskTxPos& txPos)
{
    if (vtxPos.empty())
        return false;

    return vtxPos.back().txPos == txPos;
}

// read name tx and extract: name, value and rentalDays
// optionaly it can extract destination address and check if tx is mine (note: it does not check if address is valid)
bool DecodeNameTx(const CTransaction& tx, NameTxInfo& nti, bool checkValuesCorrectness /* = true */, bool checkAddressAndIfIsMine /* = false */)
{
    if (tx.nVersion != NAMECOIN_TX_VERSION)
        return false;

    bool found = false;
    for (unsigned int i = 0; i < tx.vout.size(); i++)
    {
        const CTxOut& out = tx.vout[i];
        NameTxInfo ntiTmp;
        if (DecodeNameScript(out.scriptPubKey, ntiTmp, checkValuesCorrectness, checkAddressAndIfIsMine) &&
            ntiTmp.op != OP_NAME_COMMIT)
        {
            // If more than one name op, fail
            if (found)
                return false;

            nti = ntiTmp;
            nti.nOut = i;
            found = true;
        }
    }

    if (found) nti.err_msg = "";
    return found;
}

int IndexOfNameOutput(const CTransaction& tx)
{
    NameTxInfo nti;
    if (DecodeNameTx(tx, nti))
        return nti.nOut;
    uint256 hashCommit;
    int nOut = -1;
    if (DecodeNameCommitTx(tx, hashCommit, nOut))
        return nOut;
    throw runtime_error("IndexOfNameOutput() : name output not found");
}

void CNamecoinHooks::AddToPendingNames(const CTransaction& tx)
{
    if (tx.nVersion != NAMECOIN_TX_VERSION)
        return;

    if (tx.vout.size() < 1)
    {
        error("AddToPendingNames() : no output in tx %s\n", tx.ToString().c_str());
        return;
    }

    NameTxInfo nti;
    uint256 hashCommit;
    int nCommitOut = -1;
    if (!DecodeNameTx(tx, nti) && DecodeNameCommitTx(tx, hashCommit, nCommitOut))
        return;
    if (!DecodeNameTx(tx, nti))
    {
        error("AddToPendingNames() : could not decode name script in tx %s", tx.ToString().c_str());
        return;
    }

    {
        LOCK(cs_main);
        mapNamePending[nti.vchName].insert(tx.GetHash());
        printf("AddToPendingNames(): added %s %s from tx %s", nameFromOp(nti.op).c_str(), stringFromVch(nti.vchName).c_str(), tx.ToString().c_str());
    }
}

// // Checks name tx and save name data to vName if valid
// // returns true if: tx is valid name tx
// // returns false if tx is invalid name tx
// bool CNamecoinHooks::CheckInputs(const CTransactionRef& tx, const CBlockIndex* pindexBlock, vector<nameTempProxy> &vName, const CDiskTxPos& pos, const CAmount& txFee)
// {
//     if (tx->nVersion != NAMECOIN_TX_VERSION)
//         return false;

// //read name tx
//     NameTxInfo nti;
//     if (!DecodeNameTx(tx, nti, true)) {
//         if (pindexBlock->nHeight > RELEASE_HEIGHT)
//             return error("CheckInputsHook() : could not decode name tx %s in block %d", tx->GetHash().GetHex(), pindexBlock->nHeight);
//         return false;
//     }

//     CNameVal name = nti.name;
//     string sName = stringFromNameVal(name);
//     string info = str( boost::format("name %s, tx=%s, block=%d, value=%s") %
//         sName % tx->GetHash().GetHex() % pindexBlock->nHeight % stringFromNameVal(nti.value));

// //check if last known tx on this name matches any of inputs of this tx
//     CNameRecord nameRec;
//     if (pNameDB->Exists(name) && !pNameDB->ReadName(name, nameRec))
//         return error("CheckInputsHook() : failed to read from name DB for %s", info);

//     bool found = false;
//     NameTxInfo prev_nti;
//     if (!nameRec.vtxPos.empty() && !nameRec.deleted()) {
//         CTransactionRef lastKnownNameTx;
//         if (!g_txindex || !g_txindex->FindTx(nameRec.vtxPos.back().txPos, lastKnownNameTx))
//             return error("CheckInputsHook() : failed to read from name DB for %s", info);
//         uint256 lasthash = lastKnownNameTx->GetHash();
//         if (!DecodeNameTx(lastKnownNameTx, prev_nti, true))
//             return error("CheckInputsHook() : Failed to decode existing previous name tx for %s. Your blockchain or nameindexV3 may be corrupt.", info);

//         for (unsigned int i = 0; i < tx->vin.size(); i++) { //this scans all scripts of tx.vin
//             if (tx->vin[i].prevout.hash != lasthash)
//                 continue;
//             found = true;
//             break;
//         }
//     }

//     switch (nti.op)
//     {
//         case OP_NAME_NEW:
//         {
//             //scan last 10 PoW block for tx fee that matches the one specified in tx
//             if (!::IsNameFeeEnough(nti, pindexBlock, txFee)) {
//                 if (pindexBlock->nHeight > RELEASE_HEIGHT)
//                     return error("CheckInputsHook() : rejected name_new because not enough fee for %s", info);
//                 return false;
//             }

//             if (NameActive(name, pindexBlock->nHeight)) {
//                 if (pindexBlock->nHeight > RELEASE_HEIGHT)
//                     return error("CheckInputsHook() : name_new on an unexpired name for %s", info);
//                 return false;
//             }
//             break;
//         }
//         case OP_NAME_UPDATE:
//         {
//             //scan last 10 PoW block for tx fee that matches the one specified in tx
//             if (!::IsNameFeeEnough(nti, pindexBlock, txFee)) {
//                 if (pindexBlock->nHeight > RELEASE_HEIGHT)
//                     return error("CheckInputsHook() : rejected name_update because not enough fee for %s", info);
//                 return false;
//             }

//             if (!found || (prev_nti.op != OP_NAME_NEW && prev_nti.op != OP_NAME_UPDATE))
//                 return error("name_update without previous new or update tx for %s", info);

//             if (prev_nti.name != name)
//                 return error("CheckInputsHook() : name_update name mismatch for %s", info);

//             if (!NameActive(name, pindexBlock->nHeight))
//                 return error("CheckInputsHook() : name_update on an expired name for %s", info);
//             break;
//         }
//         case OP_NAME_DELETE:
//         {
//             if (!found || (prev_nti.op != OP_NAME_NEW && prev_nti.op != OP_NAME_UPDATE))
//                 return error("name_delete without previous new or update tx, for %s", info);

//             if (prev_nti.name != name)
//                 return error("CheckInputsHook() : name_delete name mismatch for %s", info);

//             if (!NameActive(name, pindexBlock->nHeight))
//                 return error("CheckInputsHook() : name_delete on expired name for %s", info);
//             break;
//         }
//         default:
//             return error("CheckInputsHook() : unknown name operation for %s", info);
//     }

//     // all checks passed - record tx information to vName. It will be sorted by nTime and writen to nameindexV3 at the end of ConnectBlock
//     CNameIndex txPos2;
//     txPos2.nHeight = pindexBlock->nHeight;
//     txPos2.value = nti.value;
//     txPos2.txPos = pos;

//     nameTempProxy tmp;
//     tmp.nTime = tx->nTime;
//     tmp.name = name;
//     tmp.op = nti.op;
//     tmp.hash = tx->GetHash();
//     tmp.ind = txPos2;
//     tmp.address = (nti.op != OP_NAME_DELETE) ? nti.strAddress : "";                 // we are not interested in address of deleted name
//     tmp.prev_address = (prev_nti.op != OP_NAME_DELETE) ? prev_nti.strAddress : "";  // same

//     vName.push_back(tmp);
//     return true;
// }

// Checks name tx and save name data to vName if valid
// returns true if: (tx is valid name tx) OR (tx is not a name tx)
// returns false if tx is invalid name tx
bool ConnectInputs(CTxDB& txdb,
        map<uint256, CTxIndex>& mapTestPool,
        const CTransaction& tx,
        vector<CTransaction>& vTxPrev, //vector of all input transactions
        vector<CTxIndex>& vTxindex,
        const CBlockIndex* pindexBlock,
        const CDiskTxPos& txPos,
        vector<nameTempProxy>& vName,
        bool* pfLocalError)
{
    if (pfLocalError)
        *pfLocalError = false;

    // find prev name tx
    int nInput = 0;
    bool found = false;
    NameTxInfo prev_nti;
    if (IsIDNSCommitActive(pindexBlock->nHeight))
    {
        vector<CTxOut> vPrevOut;
        vPrevOut.reserve(tx.vin.size());
        for (unsigned int i = 0; i < tx.vin.size(); i++)
            vPrevOut.push_back(vTxPrev[i].vout[tx.vin[i].prevout.n]);
        if (!FindPrevNameInput(vPrevOut, pindexBlock->nHeight, found, nInput, prev_nti))
            return error("ConnectInputsHook() : multiple previous name transactions in %s", tx.GetHash().GetHex().c_str());
    }
    else
    {
        // Pre-fork scan, kept exactly: a failed decode may still overwrite prev_nti fields,
        // and an op-4 script never decoded.
        for (int i = 0; i < tx.vin.size(); i++)
        {
            CTxOut& out = vTxPrev[i].vout[tx.vin[i].prevout.n];
            const vector<unsigned char> vchNameBefore = prev_nti.vchName;
            bool fDecoded = DecodeNameScript(out.scriptPubKey, prev_nti);
            if (prev_nti.op == OP_NAME_COMMIT)
            {
                prev_nti.vchName = vchNameBefore;
                fDecoded = false;
            }
            if (fDecoded)
            {
                if (found)
                    return error("ConnectInputsHook() : multiple previous name transactions in %s", tx.GetHash().GetHex().c_str());
                found = true;
                nInput = i;
            }
        }
    }

    //read name tx
    NameTxInfo nti;
    if (!DecodeNameTx(tx, nti))
    {
        // A commit indexes nothing; it is only checked when a reveal spends it.
        uint256 hashCommit;
        int nCommitOut = -1;
        if (IsIDNSCommitActive(pindexBlock->nHeight) &&
            DecodeNameCommitTx(tx, hashCommit, nCommitOut))
            return true;
        if (pindexBlock->nHeight > RELEASE_HEIGHT)
            return error("ConnectInputsHook(): could not decode namecoin tx %s in block %d", tx.GetHash().GetHex().c_str(), pindexBlock->nHeight);
        return false;
    }

    vector<unsigned char> vchName = nti.vchName;
    string sName = stringFromVch(vchName);

    string info = "ConnectInputsHook(): name=" + sName + ", value=" + stringFromVch(nti.vchValue) + ", tx=" + tx.GetHash().GetHex() +
        ", block=" + boost::lexical_cast<string>(pindexBlock->nHeight) + " -";

    CNameDB dbName("r");
    CNameRecord nameRec;
    const bool fNameExists = dbName.ExistsName(vchName);
    if (fNameExists && !dbName.ReadName(vchName, nameRec))
    {
        if (pfLocalError)
            *pfLocalError = true;
        return error("ConnectInputsHook() : failed to read from name DB for name %s in tx %s",
                     sName.c_str(), tx.GetHash().GetHex().c_str());
    }

    bool fNameActive = fNameExists && !nameRec.deleted();
    if (fNameActive && NameResetExpired(nameRec, pindexBlock->nHeight))
        fNameActive = false;
    if (fNameActive && pindexBlock->nHeight > nameRec.nExpiresAt)
        fNameActive = false;

    // Term bound, gated on the mined height so pre-gate history keeps indexing
    // exactly as it did.
    if (nti.nRentalDays > GetMaxRentalDays(pindexBlock->nHeight))
    {
        if (pindexBlock->nHeight > RELEASE_HEIGHT)
            return error("%s rental term %d exceeds the %d-day bound",
                         info.c_str(), nti.nRentalDays,
                         GetMaxRentalDays(pindexBlock->nHeight));
        return false;
    }

    switch (nti.op)
    {
        case OP_NAME_NEW:
        {
            //scan last 10 PoW block for tx fee that matches the one specified in tx
            bool fFeeLocalError = false;
            if (!IsNameFeeEnough(txdb, tx, nti, pindexBlock, mapTestPool,
                                 true, false, &fFeeLocalError))
            {
                if (fFeeLocalError && pfLocalError)
                    *pfLocalError = true;
                if (pindexBlock->nHeight > RELEASE_HEIGHT)
                    return error("%s rejected name_new because not enough fee", info.c_str());
                return false;
            }

            if (fNameActive)
            {
                if (pindexBlock->nHeight > RELEASE_HEIGHT)
                    return error("%s name_new on an unexpired name", info.c_str());
                return false;
            }

            if (IsIDNSCommitActive(pindexBlock->nHeight))
            {
                string strReason;
                if (!CheckNameReveal(tx, nti, found, prev_nti,
                                     found ? vTxindex[nInput].pos : CDiskTxPos(),
                                     pindexBlock->pprev, pindexBlock->nHeight, strReason))
                    return error("%s %s", info.c_str(), strReason.c_str());
            }
            break;
        }
        case OP_NAME_UPDATE:
        {
            //scan last 10 PoW block for tx fee that matches the one specified in tx
            bool fFeeLocalError = false;
            if (!IsNameFeeEnough(txdb, tx, nti, pindexBlock, mapTestPool,
                                 true, false, &fFeeLocalError))
            {
                if (fFeeLocalError && pfLocalError)
                    *pfLocalError = true;
                if (pindexBlock->nHeight > RELEASE_HEIGHT)
                    return error("%s rejected name_update because not enough fee", info.c_str());
                return false;
            }

            if (!found || (prev_nti.op != OP_NAME_NEW && prev_nti.op != OP_NAME_UPDATE))
                return error("%s name_update without previous new or update tx", info.c_str());

            if (prev_nti.vchName != vchName)
                return error("%s name_update name mismatch", info.c_str());

            if (!fNameActive)
                return error("%s name_update on an expired name", info.c_str());
            break;
        }
        case OP_NAME_DELETE:
        {
            if (!found || (prev_nti.op != OP_NAME_NEW && prev_nti.op != OP_NAME_UPDATE))
                return error("%s name_delete without previous new or update tx", info.c_str());

            if (prev_nti.vchName != vchName)
                return error("%s name_delete name mismatch", info.c_str());

            if (!fNameActive)
                return error("%s name_delete on expired name", info.c_str());
            break;
        }
        default:
            return error("%s unknown name operation", info.c_str());
    }

    if ((nti.op == OP_NAME_UPDATE || nti.op == OP_NAME_DELETE) && !CheckNameTxPos(nameRec.vtxPos, vTxindex[nInput].pos))
    {
        if (pindexBlock->nHeight > RELEASE_HEIGHT)
            return error("ConnectInputsHook() : name %s in tx %s rejected, since previous tx (%s) is not in the name DB\n", sName.c_str(), tx.GetHash().ToString().c_str(), vTxPrev[nInput].GetHash().ToString().c_str());
        return false;
    }

    // all checks passed - record tx information to vName. It will be sorted by nTime and writen to nameindex.dat at the end of ConnectBlock
    CNameIndex txPos2;
    txPos2.nHeight = pindexBlock->nHeight;
    txPos2.vchValue = nti.vchValue;
    txPos2.txPos = txPos;

    nameTempProxy tmp;
    tmp.nTime = tx.nTime;
    tmp.vchName = vchName;
    tmp.op = nti.op;
    tmp.hash = tx.GetHash();
    tmp.ind = txPos2;

    vName.push_back(tmp);
    return true;
}

bool PrepareNameIndexConnectTransition(
    CTxDB& txdb, CBlockIndex* pindex,
    const std::set<uint256>& setDAGSkippedTxs,
    CPreparedNameIndexTransition& preparedOut,
    std::string& strError)
{
    preparedOut = CPreparedNameIndexTransition();
    strError.clear();
    if (!pindex || !pindex->phashBlock)
    {
        strError = "name-index connect preparation is missing a block index";
        return false;
    }

    preparedOut.fConnect = true;
    preparedOut.hashBlock = pindex->GetBlockHash();
    preparedOut.cursorAfter = MakeNameIndexCursor(pindex);
    preparedOut.setDAGSkippedTxs = setDAGSkippedTxs;
    preparedOut.hashTransition = ComputeNameIndexBlockTransitionIdentity(
        true, preparedOut.hashBlock, preparedOut.cursorAfter,
        preparedOut.setDAGSkippedTxs);

    CBlock block;
    if (!block.ReadFromDisk(pindex, true) ||
        block.GetHash() != preparedOut.hashBlock)
    {
        strError = strprintf(
            "name-index connect block data is missing/corrupt at height %d",
            pindex->nHeight);
        return false;
    }
    if (!ValidateNameIndexSkippedSet(block, preparedOut.setDAGSkippedTxs,
                                     strError))
        return false;
    if (!CheckCompletedNameTransition(
            preparedOut.hashTransition, preparedOut.cursorAfter,
            preparedOut.fAlreadyComplete, strError))
        return false;
    if (preparedOut.fAlreadyComplete)
        return true;

    std::vector<nameTempProxy> vName;
    for (std::vector<CTransaction>::iterator txIt = block.vtx.begin();
         txIt != block.vtx.end(); ++txIt)
    {
        CTransaction& tx = *txIt;
        if (preparedOut.setDAGSkippedTxs.count(tx.GetHash()))
            continue;
        if (tx.nVersion != NAMECOIN_TX_VERSION)
            continue;

        CTxIndex txindex;
        if (!txdb.ReadTxIndex(tx.GetHash(), txindex))
        {
            strError = strprintf(
                "name-index connect tx index is missing for %s",
                tx.GetHash().ToString().substr(0, 20).c_str());
            return false;
        }

        map<uint256, CTxIndex> mapTestPool;
        MapPrevTx mapInputs;
        bool fInvalid = false;
        if (!tx.FetchInputs(txdb, mapTestPool, true, false,
                            mapInputs, fInvalid))
        {
            strError = strprintf(
                "name-index connect inputs are unavailable for %s",
                tx.GetHash().ToString().substr(0, 20).c_str());
            return false;
        }

        std::vector<CTxIndex> vTxindex;
        std::vector<CTransaction> vTxPrev;
        vTxindex.reserve(tx.vin.size());
        vTxPrev.reserve(tx.vin.size());
        for (unsigned int i = 0; i < tx.vin.size(); ++i)
        {
            const COutPoint& prevout = tx.vin[i].prevout;
            MapPrevTx::iterator inputIt = mapInputs.find(prevout.hash);
            if (inputIt == mapInputs.end())
            {
                strError = "name-index connect input map is incomplete";
                return false;
            }
            vTxPrev.push_back(inputIt->second.second);
            vTxindex.push_back(inputIt->second.first);
        }

        bool fNameLocalError = false;
        bool fNameIndexable = false;
        try
        {
            fNameIndexable = ConnectInputs(
                txdb, mapTestPool, tx, vTxPrev, vTxindex, pindex,
                txindex.pos, vName, &fNameLocalError);
        }
        catch (const std::exception& e)
        {
            strError = strprintf(
                "name-index connect validation exception at height %d: %s",
                pindex->nHeight, e.what());
            return false;
        }
        if (!fNameIndexable)
        {
            if (fNameLocalError)
            {
                strError = strprintf(
                    "name-index connect local read failure at height %d",
                    pindex->nHeight);
                return false;
            }
            printf("ConnectBlockHook() : name operation %s was not indexable at height %d\n",
                   tx.GetHash().ToString().substr(0,20).c_str(),
                   pindex->nHeight);
        }
    }

    CNameDB dbName("r");
    NameEffectStateMap mapState;
    set<vector<unsigned char> > setNameNew;
    for (std::vector<nameTempProxy>::const_iterator it = vName.begin();
         it != vName.end(); ++it)
    {
        if (it->op == OP_NAME_NEW && setNameNew.count(it->vchName))
            continue;
        if (preparedOut.vEffects.size() >=
            NAMEINDEX_MAX_TRANSITION_EFFECTS)
        {
            strError = "name-index connect effect count exceeds its bound";
            return false;
        }

        bool fBeforeExists = false;
        CNameRecord before;
        if (!LoadPreparedNameState(dbName, mapState, it->vchName,
                                   fBeforeExists, before, strError))
            return false;

        CNameRecord after = fBeforeExists ? before : CNameRecord();
        after.vtxPos.push_back(it->ind);
        if (it->op == OP_NAME_NEW)
            after.nLastActiveChainIndex = after.vtxPos.size() - 1;

        after.vtxPos.back().op = it->op;
        if (!TrimNameHistory(after))
        {
            strError = "name-index connect produced an invalid active-chain index";
            return false;
        }
        if (!CalculateExpiresAt(after))
        {
            strError = "name-index connect could not calculate expiration";
            return false;
        }

        CNameIndexTransitionEffect effect;
        effect.fConnect = true;
        effect.hashSourceTx = it->hash;
        effect.vchName = it->vchName;
        effect.fBeforeExists = fBeforeExists;
        if (fBeforeExists)
            effect.before = before;
        effect.fAfterExists = true;
        effect.after = after;
        preparedOut.vEffects.push_back(effect);
        preparedOut.vPendingCleanup.push_back(
            std::make_pair(it->vchName, it->hash));
        mapState[it->vchName] = std::make_pair(true, after);
        if (it->op == OP_NAME_NEW)
            setNameNew.insert(it->vchName);
    }
    return true;
}

bool PrepareNameIndexConnectTransition(
    CTxDB& txdb, CBlockIndex* pindex,
    CPreparedNameIndexTransition& preparedOut,
    std::string& strError)
{
    const std::set<uint256> setNoSkippedTxs;
    return PrepareNameIndexConnectTransition(
        txdb, pindex, setNoSkippedTxs, preparedOut, strError);
}

bool PrepareNameIndexDisconnectTransition(
    const CBlock& block, const CBlockIndex* pindex,
    const std::set<uint256>& setDAGSkippedTxs,
    CPreparedNameIndexTransition& preparedOut,
    std::string& strError)
{
    preparedOut = CPreparedNameIndexTransition();
    strError.clear();
    if (!pindex || !pindex->phashBlock ||
        block.GetHash() != pindex->GetBlockHash())
    {
        strError = "name-index disconnect preparation received a mismatched block";
        return false;
    }

    preparedOut.fConnect = false;
    preparedOut.hashBlock = pindex->GetBlockHash();
    preparedOut.cursorAfter = MakeNameIndexCursor(pindex->pprev);
    preparedOut.setDAGSkippedTxs = setDAGSkippedTxs;
    preparedOut.hashTransition = ComputeNameIndexBlockTransitionIdentity(
        false, preparedOut.hashBlock, preparedOut.cursorAfter,
        preparedOut.setDAGSkippedTxs);
    if (!ValidateNameIndexSkippedSet(block, preparedOut.setDAGSkippedTxs,
                                     strError))
        return false;
    if (!CheckCompletedNameTransition(
            preparedOut.hashTransition, preparedOut.cursorAfter,
            preparedOut.fAlreadyComplete, strError))
        return false;
    if (preparedOut.fAlreadyComplete)
        return true;

    CNameDB dbName("r");
    NameEffectStateMap mapState;
    for (int i = (int)block.vtx.size() - 1; i >= 0; --i)
    {
        const CTransaction& tx = block.vtx[i];
        if (preparedOut.setDAGSkippedTxs.count(tx.GetHash()))
            continue;
        if (tx.nVersion != NAMECOIN_TX_VERSION)
            continue;
        if (preparedOut.vEffects.size() >=
            NAMEINDEX_MAX_TRANSITION_EFFECTS)
        {
            strError = "name-index disconnect effect count exceeds its bound";
            return false;
        }

        // Connect skips unindexable name txs and keeps connecting, so disconnect must
        // decide from state alone: a tx that is not the indexed tail was never applied.
        // Re-running the connect predicate is not possible after a rebuild.
        NameTxInfo nti;
        if (!DecodeNameTx(tx, nti))
        {
            printf("PrepareNameIndexDisconnectTransition() : name tx %s at "
                   "height %d does not decode; connect did not index it\n",
                   tx.GetHash().ToString().substr(0, 20).c_str(),
                   pindex->nHeight);
            continue;
        }

        bool fBeforeExists = false;
        CNameRecord before;
        if (!LoadPreparedNameState(dbName, mapState, nti.vchName,
                                   fBeforeExists, before, strError))
            return false;
        if (!fBeforeExists || before.vtxPos.empty())
        {
            printf("PrepareNameIndexDisconnectTransition() : name tx %s at "
                   "height %d has no indexed record; connect did not index it\n",
                   tx.GetHash().ToString().substr(0, 20).c_str(),
                   pindex->nHeight);
            continue;
        }

        // A tail that cannot be read is local corruption, not a connect skip.
        CTransaction lastTx;
        if (!lastTx.ReadFromDisk(before.vtxPos.back().txPos))
        {
            strError = "disconnected name record tail could not be read";
            return false;
        }
        if (lastTx.GetHash() != tx.GetHash())
        {
            printf("PrepareNameIndexDisconnectTransition() : name tx %s at "
                   "height %d is not the indexed tail; connect did not index it\n",
                   tx.GetHash().ToString().substr(0, 20).c_str(),
                   pindex->nHeight);
            continue;
        }

        CNameRecord after = before;
        after.vtxPos.pop_back();
        bool fAfterExists = !after.vtxPos.empty();
        if (fAfterExists)
        {
            if (nti.op == OP_NAME_NEW)
            {
                bool fFoundRegistration = false;
                for (int j = (int)after.vtxPos.size() - 1; j >= 0; --j)
                {
                    if (after.vtxPos[j].op == OP_NAME_NEW)
                    {
                        after.nLastActiveChainIndex = j;
                        fFoundRegistration = true;
                        break;
                    }
                }
                if (!fFoundRegistration)
                {
                    strError = "disconnected name history has no prior registration";
                    return false;
                }
            }
            if (!CalculateExpiresAt(after))
            {
                strError = "name-index disconnect could not calculate expiration";
                return false;
            }
        }

        CNameIndexTransitionEffect effect;
        effect.fConnect = false;
        effect.hashSourceTx = tx.GetHash();
        effect.vchName = nti.vchName;
        effect.fBeforeExists = true;
        effect.before = before;
        effect.fAfterExists = fAfterExists;
        if (fAfterExists)
            effect.after = after;
        preparedOut.vEffects.push_back(effect);
        mapState[nti.vchName] = std::make_pair(fAfterExists, after);
    }
    return true;
}

bool PrepareNameIndexDisconnectTransition(
    const CBlock& block, const CBlockIndex* pindex,
    CPreparedNameIndexTransition& preparedOut,
    std::string& strError)
{
    const std::set<uint256> setNoSkippedTxs;
    return PrepareNameIndexDisconnectTransition(
        block, pindex, setNoSkippedTxs, preparedOut, strError);
}

bool ApplyNameIndexConnectBlock(
    CTxDB& txdb, CBlockIndex* pindex,
    const std::set<uint256>& setDAGSkippedTxs,
    std::string& strError)
{
    CPreparedNameIndexTransition prepared;
    if (!PrepareNameIndexConnectTransition(
            txdb, pindex, setDAGSkippedTxs, prepared, strError))
        return false;
    bool fAlreadyApplied = false;
    return ApplyPreparedNameIndexTransition(prepared, fAlreadyApplied,
                                            strError);
}

bool ApplyNameIndexConnectBlock(
    CTxDB& txdb, CBlockIndex* pindex, std::string& strError)
{
    const std::set<uint256> setNoSkippedTxs;
    return ApplyNameIndexConnectBlock(
        txdb, pindex, setNoSkippedTxs, strError);
}

bool BlockHasNoNameEffects(const CBlock& block,
                           const std::set<uint256>& setDAGSkippedTxs)
{
    for (std::vector<CTransaction>::const_iterator it = block.vtx.begin();
         it != block.vtx.end(); ++it)
    {
        if (it->nVersion != NAMECOIN_TX_VERSION)
            continue;
        if (setDAGSkippedTxs.empty() || !setDAGSkippedTxs.count(it->GetHash()))
            return false;
    }
    return true;
}

namespace {

// The last deferred block, held as the transition that flushing must apply.
// Nothing else is retained: the intermediate blocks wrote only the same two
// keys, so replaying the last block alone reaches the same bytes.
bool g_fPendingNameCursor = false;
// A pre-release block commits only its cursor, never a transition.
bool g_fPendingNameCursorOnly = false;
CBlockIndex* g_pPendingNameIndex = NULL;
CNameIndexCursor g_pendingNameCursor;
std::set<uint256> g_setPendingNameSkipped;
int g_nPendingNameBlocks = 0;
int64_t g_nPendingNameStarted = 0;

} // namespace

int NameIndexBatchBlocks()
{
    static int nBatch = -1;
    if (nBatch < 0)
    {
        nBatch = (int)GetArg("-nameindexbatch",
                             NAMEINDEX_BATCH_BLOCKS_DEFAULT);
        if (nBatch < 0)
            nBatch = 0;
        if (nBatch > NAMEINDEX_BATCH_BLOCKS_DEFAULT)
            nBatch = NAMEINDEX_BATCH_BLOCKS_DEFAULT;
    }
    return nBatch;
}

// 0 turns deferral off: every block commits its own cursor, which is the
// pre-batching path exactly. Kept as an operator switch and as the control
// arm for measuring the change on one binary.
bool NameIndexBatchingEnabled()
{
    return NameIndexBatchBlocks() > 0;
}

bool HasPendingNameIndexCursor()
{
    return g_fPendingNameCursor;
}

int PendingNameIndexCursorBlocks()
{
    return g_nPendingNameBlocks;
}

void DiscardNameIndexCursorBatch()
{
    g_fPendingNameCursor = false;
    g_fPendingNameCursorOnly = false;
    g_pPendingNameIndex = NULL;
    g_pendingNameCursor = CNameIndexCursor();
    g_setPendingNameSkipped.clear();
    g_nPendingNameBlocks = 0;
    g_nPendingNameStarted = 0;
}

bool NameIndexCursorBatchDue()
{
    if (!g_fPendingNameCursor)
        return false;
    if (g_nPendingNameBlocks >= NameIndexBatchBlocks())
        return true;
    return g_nPendingNameStarted != 0 &&
           GetTime() - g_nPendingNameStarted >= NAMEINDEX_BATCH_MAX_SECONDS;
}

bool DeferNameIndexCursor(const CBlock& block, CBlockIndex* pindex,
                          const std::set<uint256>& setDAGSkippedTxs,
                          std::string& strError)
{
    strError.clear();
    if (!pindex || !pindex->phashBlock)
    {
        strError = "name-index cursor defer is missing a block index";
        return false;
    }
    // Same bound the prepared path enforces. An empty skip set cannot name a
    // transaction outside its block, so it needs no walk.
    if (!setDAGSkippedTxs.empty() &&
        !ValidateNameIndexSkippedSet(block, setDAGSkippedTxs, strError))
        return false;
    if (!g_fPendingNameCursor)
        g_nPendingNameStarted = GetTime();
    g_pPendingNameIndex = pindex;
    g_pendingNameCursor = MakeNameIndexCursor(pindex);
    g_setPendingNameSkipped = setDAGSkippedTxs;
    g_nPendingNameBlocks++;
    g_fPendingNameCursor = true;
    g_fPendingNameCursorOnly = false;
    return true;
}

bool DeferNameIndexTip(CBlockIndex* pindex, std::string& strError)
{
    strError.clear();
    if (!pindex || !pindex->phashBlock)
    {
        strError = "name-index cursor defer is missing a block index";
        return false;
    }
    if (g_fPendingNameCursor && !g_fPendingNameCursorOnly &&
        !FlushNameIndexCursorBatch(strError))
        return false;
    if (!g_fPendingNameCursor)
        g_nPendingNameStarted = GetTime();
    g_pPendingNameIndex = pindex;
    g_pendingNameCursor = MakeNameIndexCursor(pindex);
    g_setPendingNameSkipped.clear();
    g_nPendingNameBlocks++;
    g_fPendingNameCursor = true;
    g_fPendingNameCursorOnly = true;
    return true;
}

bool FlushNameIndexCursorBatch(std::string& strError)
{
    strError.clear();
    if (!g_fPendingNameCursor)
        return true;
    if (!g_pPendingNameIndex || !g_pPendingNameIndex->phashBlock)
    {
        strError = "deferred name-index cursor lost its block index";
        return false;
    }
    if (g_fPendingNameCursorOnly)
    {
        if (!CommitNameIndexTip(g_pPendingNameIndex, strError))
            return false;
        DiscardNameIndexCursorBatch();
        return true;
    }

    // Rebuild the effect-free transition the deferred block would have
    // applied on its own and apply exactly that, so the committed bytes and
    // the validation it passes through are the unbatched ones.
    CPreparedNameIndexTransition prepared;
    prepared.fConnect = true;
    prepared.hashBlock = g_pPendingNameIndex->GetBlockHash();
    prepared.cursorAfter = g_pendingNameCursor;
    prepared.setDAGSkippedTxs = g_setPendingNameSkipped;
    prepared.hashTransition = ComputeNameIndexBlockTransitionIdentity(
        true, prepared.hashBlock, prepared.cursorAfter,
        prepared.setDAGSkippedTxs);

    bool fAlreadyApplied = false;
    if (!ApplyPreparedNameIndexTransition(prepared, fAlreadyApplied, strError))
        return false;

    DiscardNameIndexCursorBatch();
    return true;
}

bool ApplyNameIndexDisconnectBlock(
    const CBlock& block, const CBlockIndex* pindex,
    const std::set<uint256>& setDAGSkippedTxs,
    std::string& strError)
{
    CPreparedNameIndexTransition prepared;
    if (!PrepareNameIndexDisconnectTransition(
            block, pindex, setDAGSkippedTxs, prepared, strError))
        return false;
    bool fAlreadyApplied = false;
    return ApplyPreparedNameIndexTransition(prepared, fAlreadyApplied,
                                            strError);
}

bool ApplyNameIndexDisconnectBlock(
    const CBlock& block, const CBlockIndex* pindex,
    std::string& strError)
{
    const std::set<uint256> setNoSkippedTxs;
    return ApplyNameIndexDisconnectBlock(
        block, pindex, setNoSkippedTxs, strError);
}

bool CNamecoinHooks::DisconnectInputs(const CTransaction& tx)
{
    if (tx.nVersion != NAMECOIN_TX_VERSION)
        return true;

    NameTxInfo nti;
    if (!DecodeNameTx(tx, nti))
        return error("DisconnectInputsHook() : could not decode Innova name tx");

    try
    {
        CNameDB dbName("cr+");
        if (!dbName.TxnBegin())
            return error("DisconnectInputsHook() : failed to begin name DB transaction");

        CNameRecord nameRec;
        if (!dbName.ReadName(nti.vchName, nameRec))
        {
            dbName.TxnAbort();
            return error("DisconnectInputsHook() : failed to read from name DB");
        }

    // The indexed tail must be exactly the transaction being undone.  Never
    // pop an entry speculatively after a missing/corrupt block-data read.
        if (!nameRec.vtxPos.empty())
        {
            CTransaction lastTx;
            if (!lastTx.ReadFromDisk(nameRec.vtxPos.back().txPos) ||
                lastTx.GetHash() != tx.GetHash())
            {
                dbName.TxnAbort();
                return error("DisconnectInputsHook() : name DB inconsistency - tx data missing or hash mismatch");
            }
            nameRec.vtxPos.pop_back();
        }

        bool fWriteOK = true;
        if (nameRec.vtxPos.empty())
        {
            fWriteOK = dbName.EraseName(nti.vchName);
        }
        else
        {
            if (nti.op == OP_NAME_NEW)
            {
                bool fFoundRegistration = false;
                for (int i = (int)nameRec.vtxPos.size() - 1; i >= 0; --i)
                {
                    if (nameRec.vtxPos[i].op == OP_NAME_NEW)
                    {
                        nameRec.nLastActiveChainIndex = i;
                        fFoundRegistration = true;
                        break;
                    }
                }
                if (!fFoundRegistration)
                {
                    dbName.TxnAbort();
                    return error("DisconnectInputsHook() : name history has no preceding registration");
                }
            }

            if (!CalculateExpiresAt(nameRec))
            {
                dbName.TxnAbort();
                return error("DisconnectInputsHook() : failed to calculate expiration time before writing to name DB");
            }
            fWriteOK = dbName.WriteName(nti.vchName, nameRec);
        }

        if (!fWriteOK)
        {
            dbName.TxnAbort();
            return error("DisconnectInputsHook() : failed to update name DB");
        }
        if (!dbName.TxnCommit())
            return error("DisconnectInputsHook() : failed to commit name DB transaction");
    }
    catch (const std::exception& e)
    {
        return error("DisconnectInputsHook() : name DB exception: %s", e.what());
    }

    return true;
}

string nameFromOp(int op)
{
    switch (op)
    {
        case OP_NAME_UPDATE:
            return "name_update";
        case OP_NAME_NEW:
            return "name_new";
        case OP_NAME_DELETE:
            return "name_delete";
        default:
            return "<unknown name op>";
    }
}

bool CNamecoinHooks::ExtractAddress(const CScript& script, string& address)
{
    NameTxInfo nti;
    if (!DecodeNameScript(script, nti))
        return false;

    string strOp = nameFromOp(nti.op);
    address = strOp + ": " + stringFromVch(nti.vchName);
    return true;
}

// Executes name operations in vName and writes result to innovanamesindex.dat.
// NOTE: the block should already be written to blockchain by now - otherwise this may fail.
bool CNamecoinHooks::ConnectBlock(CTxDB& txdb, CBlockIndex* pindex)
{
    CPreparedNameIndexTransition prepared;
    std::string strError;
    if (!PrepareNameIndexConnectTransition(txdb, pindex, prepared, strError))
        return error("ConnectBlockHook() : preparation failed: %s",
                     strError.c_str());
    bool fAlreadyApplied = false;
    if (!ApplyPreparedNameIndexTransition(prepared, fAlreadyApplied,
                                          strError))
        return error("ConnectBlockHook() : apply failed: %s",
                     strError.c_str());
    return true;
}

bool CNamecoinHooks::IsNameTx(int nVersion)
{
    return nVersion == NAMECOIN_TX_VERSION;
}

bool CNamecoinHooks::IsNameScript(CScript scr)
{
    NameTxInfo nti;
    return DecodeNameScript(scr, nti, false);
}

bool CNamecoinHooks::deletePendingName(const CTransaction& tx)
{
    NameTxInfo nti;
    if (DecodeNameTx(tx, nti, false) && mapNamePending.count(nti.vchName))
    {
        mapNamePending[nti.vchName].erase(tx.GetHash());
        if (mapNamePending[nti.vchName].empty())
            mapNamePending.erase(nti.vchName);
        return true;
    }
    else
    {
        return false;
    }
}

bool CNamecoinHooks::getNameValue(const string& name, string& value)
{
    vector<unsigned char> vchName = vchFromString(name);
    CNameDB dbName("r");
    if (!dbName.ExistsName(vchName))
        return false;

    CTransaction tx;
    NameTxInfo nti;
    if (!(GetLastTxOfName(dbName, vchName, tx) && DecodeNameTx(tx, nti, false, true)))
        return false;

    if (!NameActive(dbName, vchName))
        return false;

    value = stringFromVch(nti.vchValue);

    return true;
}

bool GetPendingNameValue(const vector<unsigned char> &vchName, vector<unsigned char> &vchValue)
{
    if (!mapNamePending.count(vchName))
        return false;
    if (mapNamePending[vchName].empty())
        return false;

    // if there is a set of pending op on a single name - select last one, by nTime
    CTransaction tx;
    tx.nTime = 0;
    bool found = false;
    for (uint256 hash : mapNamePending[vchName])
    {
        if (!mempool.exists(hash))
            continue;
        if (mempool.mapTx[hash].nTime > tx.nTime)
        {
            tx = mempool.mapTx[hash];
            found = true;
        }
    }
    if (!found)
        return false;

    NameTxInfo nti;
    if (!DecodeNameTx(tx, nti, false, true))
        return false;

    vchValue = nti.vchValue;
    return true;
}

// if pending is true it will grab value from pending names. If there are no pending names it will grab value from nameindex.dat
bool GetNameValue(const vector<unsigned char> &vchName, vector<unsigned char> &vchValue, bool checkPending)
{
    bool found = false;
    if (checkPending)
        found = GetPendingNameValue(vchName, vchValue);

    if (found)
        return true;
    else
    {
        CNameDB dbName("r");
        CNameRecord nameRec;

        if (!NameActive(vchName))
            return false;
        if (!dbName.ReadName(vchName, nameRec))
            return false;
        if (nameRec.vtxPos.empty())
            return false;

        vchValue = nameRec.vtxPos.back().vchValue;
        return true;
    }
}

bool CNamecoinHooks::DumpToTextFile()
{
    CNameDB dbName("r");
    return dbName.DumpToTextFile();
}


bool CNameDB::DumpToTextFile()
{
    // ofstream myfile((GetDataDir() / "name_dump.txt").string().c_str());
    // if (!myfile.is_open())
    //     return false;

    // std::unique_ptr<CDBIterator> pcursor(NewIterator());
    // pcursor->Seek(CNameVal());
    // while (pcursor->Valid()) {
    //     CNameVal key;
    //     if (!pcursor->GetKey(key))
    //         return error("%s: failed to read key", __func__);

    //     CNameRecord value;
    //     if (!pcursor->GetValue(value))
    //         return error("%s: failed to read value", __func__);

    //     pcursor->Next();

    //     if (!value.vtxPos.empty())
    //         continue;

    //     myfile << "name =  " << stringFromNameVal(key) << "\n";
    //     myfile << "nExpiresAt " << value.nExpiresAt << "\n";
    //     myfile << "nLastActiveChainIndex " << value.nLastActiveChainIndex << "\n";
    //     myfile << "vtxPos:\n";
    //     for (unsigned int i = 0; i < value.vtxPos.size(); i++) {
    //         myfile << "    nHeight = " << value.vtxPos[i].nHeight << "\n";
    //         myfile << "    op = " << value.vtxPos[i].op << "\n";
    //         myfile << "    value = " << stringFromNameVal(value.vtxPos[i].value) << "\n";
    //     }
    //     myfile << "\n\n";
    // }

    // myfile.close();
    // return true;
    return false;
}
