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
    CHECK(wideToUtf8Path(const_cast<PWSTR>(L"\\folder\\")) == "folder");

    // Verify per-handle UserContext2 mode so concurrent opens do not double-free OpenNode.
    const auto rwParams = makeWinFspVolumeParams(true);
    CHECK(rwParams.UmFileContextIsUserContext2 == 1);
    CHECK(rwParams.ReadOnlyVolume == 0);
    const auto roParams = makeWinFspVolumeParams(false);
    CHECK(roParams.UmFileContextIsUserContext2 == 1);
    CHECK(roParams.ReadOnlyVolume == 1);
    const UINT32 serialD = deriveWinFspVolumeSerial("D:\\");
    const UINT32 serialE = deriveWinFspVolumeSerial("E:\\");
    CHECK(serialD != 0 && serialE != 0 && serialD != serialE);
    CHECK(deriveWinFspVolumeSerial("d:\\") == serialD);
    CHECK(makeWinFspVolumeParams(true, serialE).VolumeSerialNumber == serialE);

    // Verify write-intent classification and protected path detection.
    CHECK(!wantsFileWrite(FILE_OPEN << 24, FILE_READ_DATA | FILE_READ_ATTRIBUTES));
    CHECK(!wantsFileWrite(FILE_OPEN << 24, DELETE));
    CHECK(wantsFileWrite(FILE_OPEN << 24, FILE_WRITE_DATA));
    CHECK(wantsFileWrite(FILE_OPEN << 24, FILE_APPEND_DATA));
    CHECK(wantsFileWrite(FILE_OVERWRITE << 24, FILE_READ_ATTRIBUTES));
    CHECK(wantsFileWrite(FILE_OVERWRITE_IF << 24, 0));
    CHECK(wantsFileWrite(FILE_SUPERSEDE << 24, DELETE));

    CHECK(isProtectedZonePath(".zcctl"));
    CHECK(isProtectedZonePath("sub/.ZCCTL"));
    CHECK(isProtectedZonePath("Zone.sav"));
    CHECK(isProtectedZonePath("__backup.zc1"));
    CHECK(isProtectedZonePath("user.zaf"));
    CHECK(!isProtectedZonePath("sub/user.zaf"));
    CHECK(!isProtectedZonePath("Prova1.txt"));

    // Verify Explorer left-bar drive registration metadata helpers.
    CHECK(explorerDriveClsid('X') == L"{7D4E8C10-5A3B-4E21-9F61-000000000058}");
    CHECK(explorerDriveClsid('Y') == L"{7D4E8C10-5A3B-4E21-9F61-000000000059}");
    CHECK(explorerDriveClsid('Z') == L"{7D4E8C10-5A3B-4E21-9F61-00000000005A}");
    CHECK(explorerDriveClsid('X', true) == L"{7D4E8C10-5A3B-4E21-9F60-000000000058}");
    CHECK(explorerDriveClsid('Y', true) == L"{7D4E8C10-5A3B-4E21-9F60-000000000059}");
    CHECK(explorerDriveClsid('Z', true) == L"{7D4E8C10-5A3B-4E21-9F60-00000000005A}");
    CHECK(explorerDriveClsid('C').empty());
    CHECK(explorerDriveSortOrder('X') == 0x4D);
    CHECK(explorerDriveSortOrder('Y') == 0x4E);
    CHECK(explorerDriveSortOrder('Z') == 0x4F);
    CHECK(explorerDriveSortOrder('X') < explorerDriveSortOrder('Y'));
    CHECK(explorerDriveSortOrder('Y') < explorerDriveSortOrder('Z'));
    CHECK(formatWinFspVolumeLabel("", true) == "dezed");
    CHECK(formatWinFspVolumeLabel("   ", true) == "dezed");
    CHECK(formatWinFspVolumeLabel("CRIPTATA", true) == "dezed CRIPTATA");
    CHECK(formatWinFspVolumeLabel("CRIPTATA", false) == "dezed CRIPTATA (Read-Only)");
    CHECK(formatWinFspVolumeLabel("", false) == "dezed (Read-Only)");
    CHECK(explorerDriveDisplayTitle(L"", 'X') == L"dezed (X:)");
    CHECK(explorerDriveDisplayTitle(L"dezed CRIPTATA", 'Y') == L"dezed CRIPTATA (Y:)");

    INT64 sec = 0;
    INT32 nsec = 0;
    CHECK(!fileTimeToUnix(0, sec, nsec));
    CHECK(!fileTimeToUnix(static_cast<UINT64>(-1LL), sec, nsec));
    CHECK(!fileTimeToUnix(static_cast<UINT64>(-2LL), sec, nsec));
    const UINT64 ft = unixToFileTime(1700000000, 123456700);
    CHECK(fileTimeToUnix(ft, sec, nsec));
    CHECK(sec == 1700000000 && nsec == 123456700);

    auto iface = makeWinFspInterface();
    CHECK(iface.Create && iface.Open && iface.Overwrite && iface.SetBasicInfo);
    CHECK(iface.Overwrite == overwriteNode);
    CHECK(iface.SetBasicInfo == setBasicInfo);
    OpenNode node{};
    FSP_FSCTL_FILE_INFO info{};
    CHECK(iface.Overwrite(&fs, &node, 0, FALSE, 4096, &info) == STATUS_MEDIA_WRITE_PROTECTED);
    CHECK(iface.SetBasicInfo(&fs, &node, 0, 0, 0, 0, 0, &info) == STATUS_MEDIA_WRITE_PROTECTED);
    context.writable = true;
    node.isDir = true;
    CHECK(iface.Overwrite(&fs, &node, 0, FALSE, 4096, &info) == STATUS_FILE_IS_A_DIRECTORY);
    node.isDir = false;
    node.file = 0;
    CHECK(iface.Overwrite(&fs, &node, 0, FALSE, 4096, &info) == STATUS_FILE_DELETED);
    CHECK(iface.SetBasicInfo(&fs, &node, 0, 0, 0, 0, 0, &info) == STATUS_FILE_DELETED);
    node.path = "user.zaf";
    CHECK(iface.CanDelete(&fs, &node, const_cast<PWSTR>(L"\\USER.ZAF")) == STATUS_ACCESS_DENIED);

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
            *node = reinterpret_cast<PVOID>(0x1234);
            std::memset(info, 0, sizeof(*info));
            info->FileAttributes = FILE_ATTRIBUTE_DIRECTORY;
            return STATUS_SUCCESS;
        };
        fs.Interface = &iface;
        fs.UmFileContextIsUserContext2 = rwParams.UmFileContextIsUserContext2;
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
        CHECK(rsp->Rsp.Create.Opened.UserContext == 0);
        CHECK(rsp->Rsp.Create.Opened.UserContext2 == 0x1234);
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
