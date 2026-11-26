// Copyright (c) 2019-2026 The Innova Developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef INNOVA_IPFSATTACH_H
#define INNOVA_IPFSATTACH_H

#include <stdint.h>
#include <string>

namespace ipfs { namespace http { struct TransferControl; } }

// Encrypted file attachments: a fresh 32-byte key per file, a sealed manifest and
// sealed chunks, stored as one IPFS object; the record travels end to end in Nyx.

static const uint32_t IPFS_ATTACH_CHUNK = 65536;
static const size_t IPFS_ATTACH_HDR = 32;
static const size_t IPFS_ATTACH_NAME_MAX = 255;
static const size_t IPFS_ATTACH_MIME_MAX = 127;
static const size_t IPFS_ATTACH_CID_MAX = 128;
static const uint64_t IPFS_ATTACH_DEFAULT_MAX = 100ULL * 1024 * 1024;

struct IpfsAttachRecord
{
    std::string cid;
    uint8_t key[32];
    uint64_t size;
    uint8_t sha256[32];
    std::string mime;
    std::string name;
    IpfsAttachRecord();
    ~IpfsAttachRecord();
};

/** Text of a Nyx message carrying a record; plain text never starts with it. */
const std::string& IpfsAttachTag();
bool IpfsAttachIsRecord(const std::string& text);
std::string IpfsAttachEncode(const IpfsAttachRecord& r);
bool IpfsAttachDecode(const std::string& text, IpfsAttachRecord& r);

/** Exact ciphertext length for a plaintext of size bytes and the given manifest fields. */
uint64_t IpfsAttachCipherSize(uint64_t size, const std::string& name, const std::string& mime);

/** Name is reduced to its final path component and sanitised. */
std::string IpfsAttachCleanName(const std::string& name);

/** Seals inPath to outPath under a fresh key; fills r except cid. */
bool IpfsAttachEncrypt(const std::string& inPath, const std::string& outPath, const std::string& name,
                       const std::string& mime, uint64_t maxSize, IpfsAttachRecord& r, std::string& sError);
/** Opens inPath into outPath; any mismatch with r or any altered byte fails and leaves no output. */
bool IpfsAttachDecrypt(const std::string& inPath, const std::string& outPath, const IpfsAttachRecord& r,
                       std::string& sError);

/** Endpoints from -ipfsapi then -ipfsfallback. */
std::string IpfsApiEndpoint();
std::string IpfsFallbackEndpoint();
uint64_t IpfsMaxFileBytes();
/** Applies -ipfs* timeouts and proxy to the IPFS transport. */
/** SOCKS5 for non-loopback IPFS: -ipfsproxy, -tor, -proxy, else the bundled tor with -nativetor. */
std::string IpfsProxy();
void IpfsApplyArgs();
std::string IpfsSetupHint();

/** Uploads a file through the first reachable endpoint; ctrl may be NULL. */
bool IpfsAttachUpload(const std::string& path, std::string& cid, ipfs::http::TransferControl* ctrl,
                      std::string& sError);
/** Fetches exactly expectBytes for cid into outPath. */
bool IpfsAttachDownload(const std::string& cid, uint64_t expectBytes, const std::string& outPath,
                        ipfs::http::TransferControl* ctrl, std::string& sError);

#endif // INNOVA_IPFSATTACH_H
