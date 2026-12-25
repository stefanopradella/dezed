#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "desktop_prompt_win.hpp"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace dezed::daemon {
namespace {

constexpr UINT kMsgCancelDialog = WM_APP + 1;
constexpr int kCtrlLabel = 1001;
constexpr int kCtrlEdit = 1002;
constexpr int kCtrlIcon = 1004;

struct DialogContext {
    const PromptRequest* request = nullptr;
    PasswordBuffer<char>* password = nullptr;
    PromptStatus status = PromptStatus::cancelled;
    std::mutex* mutex = nullptr;
    void** activeDialog = nullptr;
    std::atomic<bool>* cancelled = nullptr;
};

std::wstring utf8ToWide(std::string_view text) {
    if (text.empty()) {
        return {};
    }
    const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) {
        return {};
    }
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
    return out;
}

void appendWord(std::vector<BYTE>& buf, WORD v) {
    buf.push_back(static_cast<BYTE>(v & 0xff));
    buf.push_back(static_cast<BYTE>((v >> 8) & 0xff));
}

void appendDword(std::vector<BYTE>& buf, DWORD v) {
    appendWord(buf, static_cast<WORD>(v & 0xffff));
    appendWord(buf, static_cast<WORD>((v >> 16) & 0xffff));
}

void alignDword(std::vector<BYTE>& buf) {
    while ((buf.size() % 4) != 0) {
        buf.push_back(0);
    }
}

void appendWideString(std::vector<BYTE>& buf, const wchar_t* s) {
    for (const wchar_t* p = s; *p != L'\0'; ++p) {
        appendWord(buf, static_cast<WORD>(*p));
    }
    appendWord(buf, 0);
}

void appendItem(std::vector<BYTE>& buf, DWORD style, short x, short y, short cx, short cy,
                WORD id, WORD classAtom, const wchar_t* text) {
    alignDword(buf);
    appendDword(buf, style | WS_CHILD | WS_VISIBLE);
    appendDword(buf, 0); // exStyle
    appendWord(buf, static_cast<WORD>(x));
    appendWord(buf, static_cast<WORD>(y));
    appendWord(buf, static_cast<WORD>(cx));
    appendWord(buf, static_cast<WORD>(cy));
    appendWord(buf, id);
    appendWord(buf, 0xffff);
    appendWord(buf, classAtom);
    appendWideString(buf, text);
    appendWord(buf, 0); // extra bytes
}

std::vector<BYTE> buildDialogTemplate(const std::wstring& title, const std::wstring& label) {
    std::vector<BYTE> buf;
    appendDword(buf, DS_CENTER | WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_SETFONT);
    appendDword(buf, 0);
    appendWord(buf, 6); // item count
    appendWord(buf, 0);
    appendWord(buf, 0);
    appendWord(buf, 290);
    appendWord(buf, 112);
    appendWord(buf, 0); // menu
    appendWord(buf, 0); // class
    appendWideString(buf, title.c_str());
    appendWord(buf, 9); // font size
    appendWideString(buf, L"Segoe UI");

    appendItem(buf, SS_ICON | SS_CENTERIMAGE, 14, 12, 24, 30, kCtrlIcon, 0x0082, L"");
    appendItem(buf, SS_LEFT, 44, 12, 232, 30, kCtrlLabel, 0x0082, label.c_str());
    appendItem(buf, SS_LEFT, 14, 46, 262, 10, 1003, 0x0082, L"Password");
    appendItem(buf, ES_LEFT | ES_PASSWORD | ES_AUTOHSCROLL | WS_BORDER | WS_TABSTOP, 14, 58, 262, 16, kCtrlEdit, 0x0081, L"");
    appendItem(buf, BS_DEFPUSHBUTTON | WS_TABSTOP, 160, 88, 56, 16, IDOK, 0x0080, L"Unlock");
    appendItem(buf, BS_PUSHBUTTON | WS_TABSTOP, 220, 88, 56, 16, IDCANCEL, 0x0080, L"Cancel");
    return buf;
}

INT_PTR CALLBACK dialogProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* ctx = reinterpret_cast<DialogContext*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
    case WM_INITDIALOG: {
        ctx = reinterpret_cast<DialogContext*>(lParam);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(ctx));
        {
            std::lock_guard lock(*ctx->mutex);
            *ctx->activeDialog = hwnd;
        }
        if (ctx->cancelled->load()) {
            ctx->status = PromptStatus::cancelled;
            EndDialog(hwnd, IDCANCEL);
            return TRUE;
        }
        if (const HICON icon = LoadIconW(GetModuleHandleW(nullptr), L"DEZED_APP_ICON")) {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(icon));
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(icon));
            SendDlgItemMessageW(hwnd, kCtrlIcon, STM_SETICON, reinterpret_cast<WPARAM>(icon), 0);
        }
        SetFocus(GetDlgItem(hwnd, kCtrlEdit));
        return FALSE;
    }
    case kMsgCancelDialog:
        if (ctx) {
            ctx->status = PromptStatus::cancelled;
        }
        EndDialog(hwnd, IDCANCEL);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wParam) == IDOK && ctx) {
            PasswordBuffer<wchar_t> wide;
            const int len = GetDlgItemTextW(hwnd, kCtrlEdit, wide.data.data(),
                                            static_cast<int>(wide.data.size()));
            SetDlgItemTextW(hwnd, kCtrlEdit, L"");
            ctx->password->clear();
            if (len > 0) {
                const int utf8Len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                                        wide.data.data(), len,
                                                        ctx->password->data.data(),
                                                        static_cast<int>(ctx->password->data.size()),
                                                        nullptr, nullptr);
                if (utf8Len > 0) {
                    ctx->password->size = static_cast<std::size_t>(utf8Len);
                    ctx->status = PromptStatus::ok;
                } else {
                    ctx->password->clear();
                    ctx->status = PromptStatus::error;
                }
            } else {
                ctx->password->size = 0;
                ctx->status = PromptStatus::ok;
            }
            wide.clear();
            if (ctx->status == PromptStatus::ok && ctx->request && ctx->request->validate) {
                HWND editCtrl = GetDlgItem(hwnd, kCtrlEdit);
                HWND okCtrl = GetDlgItem(hwnd, IDOK);
                if (editCtrl) EnableWindow(editCtrl, FALSE);
                if (okCtrl) EnableWindow(okCtrl, FALSE);
                const auto validation = ctx->request->validate(*ctx->password);
                if (validation == PromptValidationResult::ok) {
                    EndDialog(hwnd, IDOK);
                    return TRUE;
                }
                ctx->password->clear();
                if (editCtrl) EnableWindow(editCtrl, TRUE);
                if (okCtrl) EnableWindow(okCtrl, TRUE);
                if (ctx->cancelled->load()) {
                    ctx->status = PromptStatus::cancelled;
                    EndDialog(hwnd, IDCANCEL);
                    return TRUE;
                }
                if (validation == PromptValidationResult::wrongPassword) {
                    MessageBoxW(hwnd, L"Incorrect password. Please try again.",
                                L"Unlock ZoneCentral Volume", MB_OK | MB_ICONERROR);
                    if (ctx->cancelled->load()) {
                        ctx->status = PromptStatus::cancelled;
                        EndDialog(hwnd, IDCANCEL);
                        return TRUE;
                    }
                    SetDlgItemTextW(hwnd, kCtrlEdit, L"");
                    if (editCtrl) SetFocus(editCtrl);
                    return TRUE;
                }
                ctx->status = PromptStatus::error;
                EndDialog(hwnd, IDCANCEL);
                return TRUE;
            }
            EndDialog(hwnd, IDOK);
            return TRUE;
        }
        if (LOWORD(wParam) == IDCANCEL) {
            SetDlgItemTextW(hwnd, kCtrlEdit, L"");
            if (ctx) {
                ctx->status = PromptStatus::cancelled;
            }
            EndDialog(hwnd, IDCANCEL);
            return TRUE;
        }
        break;
    case WM_DESTROY:
        if (ctx) {
            std::lock_guard lock(*ctx->mutex);
            *ctx->activeDialog = nullptr;
        }
        break;
    default:
        break;
    }
    return FALSE;
}

} // namespace

PromptStatus WindowsDesktopPrompter::prompt(const PromptRequest& request, PasswordBuffer<char>& password) {
    password.clear();
    if (cancelled_.load()) {
        return PromptStatus::cancelled;
    }
    std::string body = request.message;
    if (!request.volumeLabel.empty()) {
        body += "\nVolume: " + request.volumeLabel;
    }
    if (request.readOnly) {
        body += " (Read-Only)";
    }
    auto tmpl = buildDialogTemplate(utf8ToWide(request.title), utf8ToWide(body));
    DialogContext ctx{
        .request = &request,
        .password = &password,
        .status = PromptStatus::cancelled,
        .mutex = &mutex_,
        .activeDialog = &activeDialog_,
        .cancelled = &cancelled_,
    };
    DialogBoxIndirectParamW(GetModuleHandleW(nullptr),
                            reinterpret_cast<const DLGTEMPLATE*>(tmpl.data()),
                            nullptr, dialogProc, reinterpret_cast<LPARAM>(&ctx));
    if (ctx.status != PromptStatus::ok) {
        password.clear();
    }
    return ctx.status;
}

void WindowsDesktopPrompter::cancel() {
    cancelled_.store(true);
    std::lock_guard lock(mutex_);
    if (activeDialog_ != nullptr) {
        PostMessageW(static_cast<HWND>(activeDialog_), kMsgCancelDialog, 0, 0);
    }
}

} // namespace dezed::daemon
