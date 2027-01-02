// SPDX-License-Identifier: GPL-3.0-or-later
// ice-amsi.dll. Before PowerShell or another program runs a script, Windows asks every antivirus
// on the PC about it. The interface for that is called AMSI, the Antimalware Scan Interface.
//
// Windows loads this DLL into all of these programs, and a mistake in here would break them. So it
// never looks at the script. It only passes it on to ICE in the background, and waits for a short
// time. If there is no answer, the script runs. `ice scripts on` tells Windows about this DLL.

#include "ask_ice.h"

#include <windows.h>
// These only work after windows.h.
#include <amsi.h>
#include <objbase.h>

#include <algorithm>
#include <iterator>
#include <type_traits>

namespace {

// The number of this class. platform/src/script_check.cpp writes the same one into the registry.
constexpr GUID id_of_this_class{
    0x1CEB1668, 0xB6C2, 0x47BB, {0xB7, 0x04, 0xCA, 0xAF, 0x86, 0x52, 0x5A, 0x72}};

// There is only one object of each class. It's there as long as the DLL, so nobody has to count
// who uses it.
template <typename Interface> class SingleObject : public Interface {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID id, void** object) override
    {
        if (object == nullptr) {
            return E_POINTER;
        }
        const bool is_known = id == __uuidof(IUnknown) || id == __uuidof(Interface);
        *object = is_known ? static_cast<Interface*>(this) : nullptr;
        return is_known ? S_OK : E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return 2; }
    ULONG STDMETHODCALLTYPE Release() override { return 1; }
};

// Windows asks this one. Several threads can do that at the same time.
class Provider final : public SingleObject<IAntimalwareProvider> {
public:
    HRESULT STDMETHODCALLTYPE Scan(IAmsiStream* script, AMSI_RESULT* result) override
    {
        if (script == nullptr || result == nullptr) {
            return E_INVALIDARG;
        }
        *result = AMSI_RESULT_NOT_DETECTED;
        try {
            if (should_block(*script)) {
                *result = AMSI_RESULT_DETECTED;
            }
        } catch (...) {
            // Most likely, there is no memory left. An exception must not get into the program.
        }
        return S_OK;
    }

    void STDMETHODCALLTYPE CloseSession(ULONGLONG) override {}

    HRESULT STDMETHODCALLTYPE DisplayName(LPWSTR* name) override
    {
        constexpr wchar_t text[] = L"ICE antivirus";
        if (name == nullptr) {
            return E_POINTER;
        }
        *name = static_cast<LPWSTR>(CoTaskMemAlloc(sizeof(text))); // the caller frees it
        if (*name == nullptr) {
            return E_OUTOFMEMORY;
        }
        std::copy(std::begin(text), std::end(text), *name);
        return S_OK;
    }
};

Provider provider;

// COM doesn't get an object from a DLL, but something that makes one.
class Factory final : public SingleObject<IClassFactory> {
public:
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID id, void** object) override
    {
        if (object == nullptr) {
            return E_POINTER;
        }
        *object = nullptr;
        return outer != nullptr ? CLASS_E_NOAGGREGATION : provider.QueryInterface(id, object);
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL) override { return S_OK; }
};

Factory factory;

// A program can still use them while it ends, so there must not be anything that cleans them up.
static_assert(std::is_trivially_destructible_v<Provider> &&
              std::is_trivially_destructible_v<Factory>);

} // namespace

STDAPI DllGetClassObject(REFCLSID wanted, REFIID id, LPVOID* object)
{
    if (object == nullptr) {
        return E_POINTER;
    }
    *object = nullptr;
    return wanted == id_of_this_class ? factory.QueryInterface(id, object)
                                      : CLASS_E_CLASSNOTAVAILABLE;
}

// The DLL stays until the program ends.
STDAPI DllCanUnloadNow()
{
    return S_FALSE;
}
