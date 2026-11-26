// Copyright (c) 2025 The Innova developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BOOTSTRAP_H
#define BOOTSTRAP_H

#include <deque>
#include <map>
#include <string>
#include <functional>
#include <utility>
#include <vector>
#include <boost/filesystem.hpp>

#include "uint256.h"

namespace Bootstrap {

static const std::string GITHUB_API_LATEST = "https://api.github.com/repos/innova-foundation/innova/releases/latest";

static const std::string BOOTSTRAP_FILENAME = "innovabootstrap.zip";

static const std::string GITHUB_API_RELEASES = "https://api.github.com/repos/innova-foundation/innova/releases?per_page=15";

// sha256sum-format list of the split parts (innovabootstrap.zip.001, ...) and the joined zip
static const std::string BOOTSTRAP_MANIFEST = "innovabootstrap.sha256";

// Detached signature beside the manifest: base64 of `signmessage` over the manifest bytes
static const std::string BOOTSTRAP_SIGNATURE_SUFFIX = ".sig";

// Hex public key that signs release manifests. Placeholder: empty refuses every mainnet
// manifest until the release key is set. -bootstrapmanifestpubkey applies off mainnet only.
static const std::string BOOTSTRAP_MANIFEST_PUBKEY_PLACEHOLDER = "";
static const std::string BOOTSTRAP_MANIFEST_PUBKEY = BOOTSTRAP_MANIFEST_PUBKEY_PLACEHOLDER;

// Resolves strDest inside dataDir (relative paths against it); refuses existing non-dump files
bool ConfineToDataDir(const boost::filesystem::path& dataDir, const std::string& strDest, boost::filesystem::path& out);

// Release assets of the official repository only
bool IsOfficialReleaseUrl(const std::string& url);

// True when strSig is a compact signature by strPubKeyHex over the manifest bytes
// The manifest key for this network. Mainnet uses only the built-in key; false, with
// strErr set, when the build has none.
bool ResolveManifestKey(bool fMainnet, const std::string& strOverride, std::string& strKey, std::string& strErr);
bool VerifyManifestSignature(const std::string& manifest, const std::string& strSig, const std::string& strPubKeyHex);

// '# tip <hash>' in the manifest, empty if absent or malformed
std::string ParseManifestTip(const std::string& manifest);

typedef std::function<void(int64_t, int64_t)> ProgressCallback;

// Point a curl handle at a CA store that exists on this machine
void SetupCurlTls(void* curl);

std::string FetchLatestManifestUrl();

// Every release manifest, newest first
std::vector<std::string> FetchManifestUrls();

bool ApplyManifest(const std::string& manifestUrl,
                   const boost::filesystem::path& dataDir,
                   ProgressCallback progressCallback = nullptr,
                   bool* pfTryOlder = nullptr);

bool ExtractZip(const boost::filesystem::path& zipPath,
                const boost::filesystem::path& destDir);

bool DownloadAndApply(const std::string& url,
                      const boost::filesystem::path& dataDir,
                      ProgressCallback progressCallback = nullptr);

bool IsNeeded(const boost::filesystem::path& dataDir);

static const std::string TEMP_ZIP = "bootstrap_temp.zip";
// Parts of TEMP_ZIP whose hash checked, as "<sha256> <offset> <size>" lines
static const std::string PARTS_STATE = "bootstrap_temp.parts";

// fKeepDownload keeps TEMP_ZIP and PARTS_STATE for a resume
void CleanupTempFiles(const boost::filesystem::path& dataDir, bool fKeepDownload = false);

// True once a shutdown was requested; every bootstrap loop polls it
bool Stopping();

// https, no userinfo/query/fragment in the authority, host on the allow list
bool IsUrlAllowed(const std::string& url);

struct NetSettings {
    std::string strProxy;          // -proxy
    std::string strTor;            // -tor
    int nSocks = 5;
    bool fNativeTor = false;
    bool fTorReady = false;        // bundled Tor is running
    std::vector<std::string> vOnlyNet;
};
// False when the settings keep the node on Tor and no proxy is usable; strProxy empty = direct
bool ResolveProxy(const NetSettings& s, std::string& strProxy);
void SetNativeTorReady(bool fReady);

struct PartSpec {
    std::string url;
    std::string hash;   // lowercase hex sha256
    int64_t nSize;
};

enum DlResult { DL_OK, DL_FAIL, DL_BADHASH, DL_NORANGE };

// Fetches the parts into file at their offsets over nConns connections, in nChunk ranges (0 = whole
// parts), hashing each part and the whole file in order. Verified parts listed in stateFile are re-hashed
// and kept. fAnyScheme admits non-https URLs (tests). fWholeOnly (nChunk 0) never sends a Range header.
DlResult DownloadParts(const std::vector<PartSpec>& vParts, const std::string& strZipHash,
                       const boost::filesystem::path& file, const boost::filesystem::path& stateFile,
                       int nConns, int64_t nChunk, ProgressCallback progressCallback = nullptr,
                       bool fAnyScheme = false, bool fWholeOnly = false);

// Rate over the last few seconds and a progress line with MB/s and time left
class RateMeter {
public:
    void Add(int64_t nBytes, int64_t nMillis);
    double Rate() const;   // bytes per second, 0 until known
    std::string Describe(int64_t nNow, int64_t nTotal) const;
private:
    std::deque<std::pair<int64_t, int64_t> > d;
};
std::string FormatEta(int64_t nSecs);

// The staged best chain must end at strTipHash and pass every checkpoint at or below its tip
bool CheckStagedChain(const boost::filesystem::path& txdbDir, const std::map<int, uint256>& checkpoints,
                      const std::string& strTipHash);

// Refuses a staged chain that is unreadable, below DATABASE_VERSION, or not above the local tip
bool CheckStaged(const boost::filesystem::path& stage, const boost::filesystem::path& dataDir);

// Set by the GUI or RPC; the next start applies the bootstrap over the existing chain
static const std::string REQUEST_FILENAME = "bootstrap.request";
static const int64_t STALE_TIP_SECONDS = 2 * 24 * 60 * 60;
static const int FAR_BEHIND_BLOCKS = 10000;

enum Offer { OFFER_NONE, OFFER_EMPTY, OFFER_BEHIND };

// nManifestHeight < 0 = unknown: only an empty datadir is offered
Offer Decide(bool fEmpty, int nLocalHeight, int64_t nTipTime, int nManifestHeight, int64_t nNow);

// Best-chain height and tip time read straight from txleveldb, before the block index loads
bool ReadLocalTip(const boost::filesystem::path& dataDir, int& nHeight, int64_t& nTipTime);

// '# height N' in the manifest, -1 if absent
int ParseManifestHeight(const std::string& manifest);
// Height of the manifest at url (empty = latest release); -1 for a plain zip or no height
int FetchManifestHeight(const std::string& url = "", long nTimeoutSecs = 30);

// False when the local chain is at or past nManifestHeight (unknown height = true)
bool IsNewerThanLocal(const boost::filesystem::path& dataDir, int nManifestHeight);

// Set after a bootstrap over an existing chain; cleared once the wallet rescan completes
static const std::string RESCAN_FILENAME = "bootstrap.rescan";

// Reads the local tip and, only for a stale tip, the published height
Offer Evaluate(const boost::filesystem::path& dataDir, int64_t nNow, int* pnLocalHeight = nullptr, int* pnManifestHeight = nullptr,
               const std::string& url = "", long nTimeoutSecs = 30);

bool WriteRequest(const boost::filesystem::path& dataDir, const std::string& url);
bool ReadRequest(const boost::filesystem::path& dataDir, std::string& url);
void ClearRequest(const boost::filesystem::path& dataDir);

static const std::string JOURNAL_FILENAME = "bootstrap.journal";

// Moves the staged chain into dataDir. Existing targets and blk*.dat the stage lacks go aside
// as *.bootstrap-old and come back on any failure; a fsync'd journal covers a crash.
// strFailOn forces a failure, nCrashAt stops dead at that step (tests).
bool SwapInStaged(const boost::filesystem::path& stage, const boost::filesystem::path& dataDir,
                  const std::string& strFailOn = "", int nCrashAt = -1);

// Rolls an interrupted apply back, or finishes it once committed. False if no journal.
bool RecoverJournal(const boost::filesystem::path& dataDir);


// -reindex: blk*.dat move to REINDEX_DIRNAME, the chain database is dropped, and the files are
// imported back. REINDEX_STATE is "stage" while files move and "import" until the import ends.
static const std::string REINDEX_DIRNAME = "reindex";
static const std::string REINDEX_STATE = "state";
std::string ReadReindexState(const boost::filesystem::path& dataDir);
bool StageReindex(const boost::filesystem::path& dataDir, std::string& strError);
std::vector<boost::filesystem::path> ReindexFiles(const boost::filesystem::path& dataDir);
// Removes the staged files and asks the next start to rescan the wallet
bool FinishReindex(const boost::filesystem::path& dataDir);

}

#endif
