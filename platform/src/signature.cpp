// SPDX-License-Identifier: GPL-3.0-or-later
#include "ice/platform/signature.h"

#include "ice/platform/text.h"
#include "open_file.h"
#include "sha256_stream.h"

#include <windows.h>
// These only work after windows.h.
#include <bcrypt.h>
#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>
// And this one only works after wintrust.h.
#include <mscat.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <format>
#include <iterator>
#include <span>
#include <string>
#include <string_view>
#include <vector>

// There are two kinds of signatures. Most programs carry it inside. For most files of Windows,
// and for many drivers, the hash is on a signed list in Windows' catalog folder.

namespace ice::platform {
namespace {

constexpr std::size_t block_size = 1024 * 1024;

// Whether a certificate may sign parts of Windows. Microsoft also signs drivers
// from other companies, but with a certificate that has another purpose. That
// difference matters, because malware has been signed that way too.
bool may_sign_windows(PCCERT_CONTEXT certificate)
{
    DWORD size = 0;
    if (!CertGetEnhancedKeyUsage(certificate, CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG, nullptr,
                                 &size)) {
        return false;
    }
    // Windows fills this with a CERT_ENHKEY_USAGE and the texts it points to.
    std::vector<std::max_align_t> buffer(size / sizeof(std::max_align_t) + 1);
    auto* const usage = reinterpret_cast<CERT_ENHKEY_USAGE*>(buffer.data());
    if (!CertGetEnhancedKeyUsage(certificate, CERT_FIND_EXT_ONLY_ENHKEY_USAGE_FLAG, usage, &size)) {
        return false;
    }
    const std::span purposes(usage->rgpszUsageIdentifier, usage->cUsageIdentifier);
    return std::ranges::any_of(purposes, [](const char* purpose) {
        return std::string_view(purpose) == szOID_NT5_CRYPTO; // "Windows system component"
    });
}

// Whether the certificates lead back to Microsoft's own root certificate. Anyone
// can make a certificate that only claims to come from Microsoft.
bool leads_to_microsoft(PCCERT_CHAIN_CONTEXT chain)
{
    CERT_CHAIN_POLICY_PARA question{};
    question.cbSize = sizeof(question);
    CERT_CHAIN_POLICY_STATUS answer{};
    answer.cbSize = sizeof(answer);
    return CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, chain, &question,
                                            &answer) != FALSE &&
           answer.dwError == 0;
}

// The same name that Windows shows when a program asks for more rights. Somebody who makes a
// certificate at home can write anything in there.
std::string name_in(PCCERT_CONTEXT certificate)
{
    std::array<wchar_t, 200> name{};
    CertGetNameStringW(certificate, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name.data(),
                       static_cast<DWORD>(name.size()));
    return to_safe_utf8(name.data());
}

SignatureInfo::State to_state(LONG result, DWORD details)
{
    switch (result) {
    case ERROR_SUCCESS:
        return SignatureInfo::State::genuine;
    case TRUST_E_BAD_DIGEST:
        return SignatureInfo::State::changed;
    case TRUST_E_NOSIGNATURE:
        // Windows also says this about a signature that makes no sense.
        return details == static_cast<DWORD>(TRUST_E_NOSIGNATURE) ||
                       details == static_cast<DWORD>(TRUST_E_SUBJECT_FORM_UNKNOWN) ||
                       details == static_cast<DWORD>(TRUST_E_PROVIDER_UNKNOWN)
                   ? SignatureInfo::State::none
                   : SignatureInfo::State::not_trusted;
    case TRUST_E_SUBJECT_FORM_UNKNOWN: // such as a text file
    case TRUST_E_PROVIDER_UNKNOWN:
        return SignatureInfo::State::none;
    default:
        return SignatureInfo::State::not_trusted;
    }
}

// Lets Windows check a signature, and then looks at who made it.
SignatureInfo check(WINTRUST_DATA& data)
{
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL; // stay offline
    data.dwStateAction = WTD_STATEACTION_VERIFY;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const auto no_window = static_cast<HWND>(INVALID_HANDLE_VALUE);
    const LONG result = WinVerifyTrust(no_window, &action, &data);
    SignatureInfo info;
    info.state = to_state(result, GetLastError());

    CRYPT_PROVIDER_DATA* const details = WTHelperProvDataFromStateData(data.hWVTStateData);
    const CRYPT_PROVIDER_SGNR* const signer =
        details == nullptr ? nullptr : WTHelperGetProvSignerFromChain(details, 0, FALSE, 0);
    if (info.state != SignatureInfo::State::none && signer != nullptr &&
        signer->pChainContext != nullptr && signer->pChainContext->cChain > 0 &&
        signer->pChainContext->rgpChain[0]->cElement > 0) {
        // The first certificate is the one that made the signature.
        const PCCERT_CONTEXT first =
            signer->pChainContext->rgpChain[0]->rgpElement[0]->pCertContext;
        info.signer = name_in(first);
        info.is_windows = info.state == SignatureInfo::State::genuine &&
                          leads_to_microsoft(signer->pChainContext) && may_sign_windows(first);
    }

    // Windows keeps its notes until it is told to throw them away.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(no_window, &action, &data);
    return info;
}

SignatureInfo signature_inside(const std::filesystem::path& path, HANDLE file)
{
    WINTRUST_FILE_INFO info{};
    info.cbStruct = sizeof(info);
    info.pcwszFilePath = path.c_str();
    info.hFile = file;

    WINTRUST_DATA data{};
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &info;
    return check(data);
}

// Goes through the catalogs that have a certain hash on their list.
class CatalogSearch {
public:
    CatalogSearch()
    {
        const GUID windows_files = DRIVER_ACTION_VERIFY;
        if (!CryptCATAdminAcquireContext2(&admin_, &windows_files, BCRYPT_SHA256_ALGORITHM, nullptr,
                                          0)) {
            admin_ = nullptr;
        }
    }

    ~CatalogSearch()
    {
        if (catalog_ != nullptr) {
            CryptCATAdminReleaseCatalogContext(admin_, catalog_, 0);
        }
        if (admin_ != nullptr) {
            CryptCATAdminReleaseContext(admin_, 0);
        }
    }

    CatalogSearch(const CatalogSearch&) = delete;
    CatalogSearch& operator=(const CatalogSearch&) = delete;

    // The hash that catalogs use. For a program it isn't the hash of the whole
    // file, because a signature inside the file doesn't count.
    [[nodiscard]] std::vector<BYTE> hash(HANDLE file) const
    {
        std::vector<BYTE> hash(64);
        auto size = static_cast<DWORD>(hash.size());
        if (admin_ == nullptr ||
            !CryptCATAdminCalcHashFromFileHandle2(admin_, file, &size, hash.data(), 0)) {
            return {};
        }
        hash.resize(size);
        return hash;
    }

    // Finds the next catalog. Gives false when there are no more.
    [[nodiscard]] bool next(std::vector<BYTE>& hash, CATALOG_INFO& info)
    {
        // This also lets go of the catalog from the last round.
        catalog_ = CryptCATAdminEnumCatalogFromHash(admin_, hash.data(),
                                                    static_cast<DWORD>(hash.size()), 0, &catalog_);
        info = {};
        info.cbStruct = sizeof(info);
        return catalog_ != nullptr && CryptCATCatalogInfoFromContext(catalog_, &info, 0) != FALSE;
    }

    [[nodiscard]] HCATADMIN admin() const noexcept { return admin_; }

private:
    HCATADMIN admin_ = nullptr;
    HCATINFO catalog_ = nullptr;
};

// Gives the best one that there is. A catalog that Windows doesn't trust says nothing, because
// anybody can put any hash on a list.
SignatureInfo signature_in_a_catalog(const std::filesystem::path& path, HANDLE file)
{
    SignatureInfo best;
    CatalogSearch search;
    std::vector<BYTE> hash = search.hash(file);
    if (hash.empty()) {
        return best;
    }
    // A catalog calls its files by their hash, in capitals.
    std::wstring name;
    for (const BYTE byte : hash) {
        std::format_to(std::back_inserter(name), L"{:02X}", byte);
    }

    CATALOG_INFO catalog{};
    while (!best.is_windows && search.next(hash, catalog)) {
        WINTRUST_CATALOG_INFO info{};
        info.cbStruct = sizeof(info);
        info.pcwszCatalogFilePath = catalog.wszCatalogFile;
        info.pcwszMemberTag = name.c_str();
        info.pcwszMemberFilePath = path.c_str();
        info.hMemberFile = file;
        info.pbCalculatedFileHash = hash.data();
        info.cbCalculatedFileHash = static_cast<DWORD>(hash.size());
        info.hCatAdmin = search.admin();

        WINTRUST_DATA data{};
        data.dwUnionChoice = WTD_CHOICE_CATALOG;
        data.pCatalog = &info;
        const SignatureInfo found = check(data);
        if (found.state == SignatureInfo::State::genuine) {
            best = found;
        }
    }
    return best;
}

Sha256Digest hash_of(OpenFile& file)
{
    std::vector<std::uint8_t> block(block_size);
    Sha256Stream sha256;
    while (const std::size_t count = file.read(block)) {
        sha256.update(std::span(block).first(count));
    }
    file.go_to_start();
    return sha256.finish();
}

} // namespace

SignatureInfo signature_of(const std::filesystem::path& path, const Sha256Digest& expected) noexcept
{
    try {
        // While this file is open, nobody can change or replace it. So the file
        // with the right hash is also the one whose signature gets checked.
        OpenFile file(path, GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING);
        if (hash_of(file) != expected) {
            return {};
        }
        const SignatureInfo inside = signature_inside(path, file.handle());
        if (inside.is_windows) {
            return inside;
        }
        const SignatureInfo in_a_catalog = signature_in_a_catalog(path, file.handle());
        return in_a_catalog.state == SignatureInfo::State::genuine &&
                       (in_a_catalog.is_windows || inside.state != SignatureInfo::State::genuine)
                   ? in_a_catalog
                   : inside;
    } catch (const std::exception&) {
        return {}; // for example because the file is gone
    }
}

bool is_part_of_windows(const std::filesystem::path& path, const Sha256Digest& expected) noexcept
{
    return signature_of(path, expected).is_windows;
}

} // namespace ice::platform
