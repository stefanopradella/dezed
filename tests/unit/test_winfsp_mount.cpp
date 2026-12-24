// Include the adapter to exercise its private WinFsp callbacks without a driver.
#include "../../apps/zc_fs/winfsp_mount.cpp"

#include <cstdlib>
#include <iostream>

#define CHECK(cond) do { if (!(cond)) { std::cerr << "CHECK failed at line " << __LINE__ << ": " #cond "\n"; std::abort(); } } while (0)

int main() {
    using namespace dezed::fs;
    WinFspContext context{};
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &context.security, nullptr));
    FSP_FILE_SYSTEM fs{};
    fs.UserContext = &context;

    CHECK(getSecurity(&fs, nullptr, nullptr, nullptr) == STATUS_SUCCESS);
    SIZE_T size = 0;
    CHECK(getSecurity(&fs, nullptr, nullptr, &size) == STATUS_BUFFER_OVERFLOW);
    CHECK(size == GetSecurityDescriptorLength(context.security));
    const SIZE_T required = size;
    std::vector<BYTE> buffer(required + 8, 0xCC);
    size = required - 1;
    CHECK(getSecurity(&fs, nullptr, buffer.data(), &size) == STATUS_BUFFER_OVERFLOW);
    CHECK(size == required && buffer[0] == 0xCC);
    size = buffer.size();
    CHECK(getSecurity(&fs, nullptr, buffer.data(), &size) == STATUS_SUCCESS);
    CHECK(size == required && IsValidSecurityDescriptor(buffer.data()));
    CHECK(std::memcmp(buffer.data(), context.security, required) == 0);
    CHECK(buffer[required] == 0xCC);
    size = required;
    CHECK(getSecurity(&fs, nullptr, nullptr, &size) == STATUS_SUCCESS);
    CHECK(wideToUtf8Path(const_cast<PWSTR>(L"\\")) == ".");
    CHECK(wideToUtf8Path(const_cast<PWSTR>(L"\\folder\\file.txt")) == "folder/file.txt");

    auto iface = makeWinFspInterface();
    CHECK(iface.Create && iface.Open && iface.Overwrite);
    CHECK(iface.Overwrite == overwriteNode);
    OpenNode node{};
    FSP_FSCTL_FILE_INFO info{};
    CHECK(iface.Overwrite(&fs, &node, 0, FALSE, 4096, &info) == STATUS_MEDIA_WRITE_PROTECTED);
    context.writable = true;
    node.isDir = true;
    CHECK(iface.Overwrite(&fs, &node, 0, FALSE, 4096, &info) == STATUS_FILE_IS_A_DIRECTORY);

    // Exercise WinFsp's real open dispatcher. It rejects even FILE_OPEN when
    // Overwrite is absent. Synthetic root metadata avoids needing a USB zone.
    HMODULE dll = LoadLibraryW(queryWinFspDllPath().c_str());
    if (dll) {
        const auto dispatch = reinterpret_cast<decltype(&FspFileSystemOpCreate)>(
            GetProcAddress(dll, "FspFileSystemOpCreate"));
        CHECK(dispatch);
        iface.GetSecurityByName = [](FSP_FILE_SYSTEM* fs, PWSTR, PUINT32 attrs,
                                    PSECURITY_DESCRIPTOR sd, SIZE_T* size) -> NTSTATUS {
            if (attrs) *attrs = FILE_ATTRIBUTE_DIRECTORY;
            return getSecurity(fs, nullptr, sd, size);
        };
        iface.Open = [](FSP_FILE_SYSTEM*, PWSTR, UINT32, UINT32, PVOID* node,
                        FSP_FSCTL_FILE_INFO* info) -> NTSTATUS {
            *node = nullptr;
            std::memset(info, 0, sizeof(*info));
            info->FileAttributes = FILE_ATTRIBUTE_DIRECTORY;
            return STATUS_SUCCESS;
        };
        fs.Interface = &iface;
        alignas(FSP_FSCTL_TRANSACT_REQ) BYTE reqBuf[sizeof(FSP_FSCTL_TRANSACT_REQ) + 4]{};
        alignas(FSP_FSCTL_TRANSACT_RSP) BYTE rspBuf[FSP_FSCTL_TRANSACT_RSP_SIZEMAX]{};
        auto* req = reinterpret_cast<FSP_FSCTL_TRANSACT_REQ*>(reqBuf);
        auto* rsp = reinterpret_cast<FSP_FSCTL_TRANSACT_RSP*>(rspBuf);
        req->Kind = FspFsctlTransactCreateKind;
        req->Size = sizeof(reqBuf);
        req->Req.Create.CreateOptions = (FILE_OPEN << 24) | FILE_DIRECTORY_FILE;
        req->FileName.Size = 2 * sizeof(WCHAR);
        std::memcpy(req->Buffer, L"\\", 2 * sizeof(WCHAR));
        CHECK(dispatch(&fs, req, rsp) == STATUS_SUCCESS);
        // Prove the test detects the original failure.
        iface.Overwrite = nullptr;
        CHECK(dispatch(&fs, req, rsp) == STATUS_INVALID_DEVICE_REQUEST);
        FreeLibrary(dll);
        std::cout << "WinFsp runtime root-open regression passed\n";
    } else {
        std::cout << "WinFsp runtime unavailable; dispatcher check skipped\n";
    }
    LocalFree(context.security);
    std::cout << "WinFsp callback tests passed\n";
}
