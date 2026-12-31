/* update.c - GitHub Releases auto-updater for NetGuard.
 * Supports notify / auto / off modes, numeric semver compare, HTTPS download via WinHTTP
 * (following GitHub CDN redirects), SHA-256 verification against release asset digest,
 * Authenticode status check, and silent Inno Setup launch. */
#include "update.h"
#include "version.h"
#include <ctype.h>
#include <time.h>

#ifdef _WIN32
  #include <winhttp.h>
  #include <wincrypt.h>
  #include <wintrust.h>
  #include <softpub.h>
#endif

#define CHECK_INTERVAL_S  (6 * 3600)
#define MAX_NOTES_LEN     4096
#define MAX_API_BYTES     (512 * 1024)
#define MAX_SETUP_BYTES   (100 * 1024 * 1024)

enum {
    UP_IDLE = 0,
    UP_CHECKING,
    UP_UPTODATE,
    UP_AVAILABLE,
    UP_DOWNLOADING,
    UP_VERIFYING,
    UP_INSTALLING,
    UP_ERROR
};

static const char *state_name(int s) {
    switch (s) {
        case UP_CHECKING:    return "checking";
        case UP_UPTODATE:    return "uptodate";
        case UP_AVAILABLE:   return "available";
        case UP_DOWNLOADING: return "downloading";
        case UP_VERIFYING:   return "verifying";
        case UP_INSTALLING:  return "installing";
        case UP_ERROR:       return "error";
        default:             return "idle";
    }
}

static ng_mutex g_lk;
static int  g_inited;
static char g_data_dir[320];
static char g_mode[16] = "notify";
static int  g_state = UP_IDLE;
static char g_latest[48];
static char g_asset_name[128];
static char g_download_url[600];
static char g_html_url[300];
static char g_sha256[80];
static char g_notes[MAX_NOTES_LEN];
static char g_err[300];
static uint64_t g_total_bytes;
static uint64_t g_done_bytes;
static long long g_last_check;
static int  g_signed;                  /* 1 = valid Authenticode, 0 = unsigned/unknown */
static int  g_sig_checked;
static volatile int g_busy;
static volatile int g_check_req;

static void init_lock(void) {
    if (!g_inited) { ng_mutex_init(&g_lk); g_inited = 1; }
}

static void json_esc(sb_t *o, const char *s) {
    sb_putn(o, "\"", 1);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if      (c == '"')  sb_putn(o, "\\\"", 2);
        else if (c == '\\') sb_putn(o, "\\\\", 2);
        else if (c == '\n') sb_putn(o, "\\n", 2);
        else if (c == '\r') sb_putn(o, "\\r", 2);
        else if (c == '\t') sb_putn(o, "\\t", 2);
        else if (c < 0x20)  sb_printf(o, "\\u%04x", c);
        else                sb_putn(o, (const char *)s, 1);
    }
    sb_putn(o, "\"", 1);
}

/* ------------------------------------------------------------ semver compare */
static int parse_ver(const char *s, int out[3]) {
    out[0] = out[1] = out[2] = 0;
    if (!s || !*s) return -1;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == 'v' || *s == 'V') s++;
    if (!isdigit((unsigned char)*s)) return -1;
    for (int i = 0; i < 3; i++) {
        long v = 0;
        if (!isdigit((unsigned char)*s)) break;
        while (isdigit((unsigned char)*s)) {
            v = v * 10 + (*s - '0');
            if (v > 999999) return -1;
            s++;
        }
        out[i] = (int)v;
        if (*s == '.') s++;
        else break;
    }
    return 0;
}

int update_ver_cmp(const char *a, const char *b) {
    int va[3], vb[3];
    if (parse_ver(a, va) || parse_ver(b, vb)) return 0;
    for (int i = 0; i < 3; i++) {
        if (va[i] < vb[i]) return -1;
        if (va[i] > vb[i]) return 1;
    }
    return 0;
}

/* ------------------------------------------------------------ minimal JSON helpers */
static int hex_val(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void append_utf8(char *out, size_t cap, size_t *pos, unsigned cp) {
    if (cp < 0x80) {
        if (*pos + 1 < cap) out[(*pos)++] = (char)cp;
    } else if (cp < 0x800) {
        if (*pos + 2 < cap) {
            out[(*pos)++] = (char)(0xC0 | (cp >> 6));
            out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
        }
    } else if (cp < 0x10000) {
        if (*pos + 3 < cap) {
            out[(*pos)++] = (char)(0xE0 | (cp >> 12));
            out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
        }
    } else if (cp <= 0x10FFFF) {
        if (*pos + 4 < cap) {
            out[(*pos)++] = (char)(0xF0 | (cp >> 18));
            out[(*pos)++] = (char)(0x80 | ((cp >> 12) & 0x3F));
            out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[(*pos)++] = (char)(0x80 | (cp & 0x3F));
        }
    }
}

/* Reads a JSON string starting at opening quote *pp, returns pointer past closing quote. */
static const char *read_jstr(const char *p, char *out, size_t cap) {
    size_t pos = 0;
    if (*p != '"') { if (cap) out[0] = 0; return NULL; }
    p++;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
                case '"':  if (pos + 1 < cap) out[pos++] = '"';  p++; break;
                case '\\': if (pos + 1 < cap) out[pos++] = '\\'; p++; break;
                case '/':  if (pos + 1 < cap) out[pos++] = '/';  p++; break;
                case 'b':  if (pos + 1 < cap) out[pos++] = '\b'; p++; break;
                case 'f':  if (pos + 1 < cap) out[pos++] = '\f'; p++; break;
                case 'n':  if (pos + 1 < cap) out[pos++] = '\n'; p++; break;
                case 'r':  if (pos + 1 < cap) out[pos++] = '\r'; p++; break;
                case 't':  if (pos + 1 < cap) out[pos++] = '\t'; p++; break;
                case 'u': {
                    if (p[1] && p[2] && p[3] && p[4]) {
                        int a = hex_val(p[1]), b = hex_val(p[2]), c = hex_val(p[3]), d = hex_val(p[4]);
                        if (a >= 0 && b >= 0 && c >= 0 && d >= 0) {
                            unsigned cp = (unsigned)((a << 12) | (b << 8) | (c << 4) | d);
                            p += 5;
                            if (cp >= 0xD800 && cp <= 0xDBFF && p[0] == '\\' && p[1] == 'u' &&
                                p[2] && p[3] && p[4] && p[5]) {
                                int e = hex_val(p[2]), f = hex_val(p[3]), g = hex_val(p[4]), h = hex_val(p[5]);
                                if (e >= 0 && f >= 0 && g >= 0 && h >= 0) {
                                    unsigned lo = (unsigned)((e << 12) | (f << 8) | (g << 4) | h);
                                    if (lo >= 0xDC00 && lo <= 0xDFFF) {
                                        cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                                        p += 6;
                                    }
                                }
                            }
                            append_utf8(out, cap, &pos, cp);
                            break;
                        }
                    }
                    p++;
                    break;
                }
                default: if (pos + 1 < cap) out[pos++] = *p; p++; break;
            }
        } else {
            if (pos + 1 < cap) out[pos++] = *p;
            p++;
        }
    }
    if (cap) out[pos] = 0;
    return *p == '"' ? p + 1 : NULL;
}

/* Finds a top-level key in a JSON object [obj, end). Returns value pointer or NULL. */
static const char *skip_ws(const char *p, const char *end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static const char *skip_val(const char *p, const char *end) {
    p = skip_ws(p, end);
    if (p >= end) return end;
    if (*p == '"') {
        p++;
        while (p < end && *p != '"') { if (*p == '\\' && p + 1 < end) p += 2; else p++; }
        return p < end ? p + 1 : end;
    }
    if (*p == '{' || *p == '[') {
        int depth = 0;
        while (p < end) {
            if (*p == '"') { p = skip_val(p, end); continue; }
            if (*p == '{' || *p == '[') depth++;
            else if (*p == '}' || *p == ']') { if (--depth == 0) return p + 1; }
            p++;
        }
        return end;
    }
    while (p < end && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
    return p;
}

static const char *obj_find(const char *obj, const char *end, const char *key) {
    const char *p = skip_ws(obj, end);
    if (p >= end || *p != '{') return NULL;
    p++;
    char kbuf[128];
    while (p < end) {
        p = skip_ws(p, end);
        if (p >= end || *p == '}') break;
        if (*p == ',') { p++; continue; }
        if (*p != '"') break;
        p = read_jstr(p, kbuf, sizeof kbuf);
        if (!p) break;
        p = skip_ws(p, end);
        if (p >= end || *p != ':') break;
        p = skip_ws(p + 1, end);
        if (!strcmp(kbuf, key)) return p;
        p = skip_val(p, end);
    }
    return NULL;
}

static int parse_release_json(const char *json, size_t len,
                              char *tag, size_t tagn,
                              char *html_url, size_t hn,
                              char *notes, size_t nn,
                              char *asset_name, size_t an,
                              char *dl_url, size_t dn,
                              char *sha256, size_t sn,
                              uint64_t *asset_size) {
    const char *end = json + len;
    tag[0] = html_url[0] = notes[0] = asset_name[0] = dl_url[0] = sha256[0] = 0;
    *asset_size = 0;

    const char *v = obj_find(json, end, "tag_name");
    if (!v || *v != '"' || !read_jstr(v, tag, tagn)) return -1;
    v = obj_find(json, end, "html_url");
    if (v && *v == '"') read_jstr(v, html_url, hn);
    v = obj_find(json, end, "body");
    if (v && *v == '"') read_jstr(v, notes, nn);

    const char *arr = obj_find(json, end, "assets");
    if (!arr || *arr != '[') return 0;
    const char *p = arr + 1;
    char cand_name[128] = "", cand_url[600] = "", cand_dig[128] = "";
    uint64_t cand_sz = 0;
    int got_best = 0;
    while (p < end) {
        p = skip_ws(p, end);
        if (p >= end || *p == ']') break;
        if (*p == ',') { p++; continue; }
        if (*p != '{') break;
        const char *oend = skip_val(p, end);
        char nm[128] = "", url[600] = "", dig[128] = "";
        uint64_t sz = 0;
        const char *fn = obj_find(p, oend, "name");
        const char *fu = obj_find(p, oend, "browser_download_url");
        const char *fd = obj_find(p, oend, "digest");
        const char *fs = obj_find(p, oend, "size");
        if (fn && *fn == '"') read_jstr(fn, nm, sizeof nm);
        if (fu && *fu == '"') read_jstr(fu, url, sizeof url);
        if (fd && *fd == '"') read_jstr(fd, dig, sizeof dig);
        if (fs && isdigit((unsigned char)*fs)) sz = strtoull(fs, NULL, 10);

        size_t nml = strlen(nm);
        int is_exe = nml > 4 && (tolower((unsigned char)nm[nml - 4]) == '.' &&
                                 tolower((unsigned char)nm[nml - 3]) == 'e' &&
                                 tolower((unsigned char)nm[nml - 2]) == 'x' &&
                                 tolower((unsigned char)nm[nml - 1]) == 'e');
        int is_setup = is_exe && (strstr(nm, "Setup") || strstr(nm, "setup"));
        if (is_exe && (!got_best || is_setup)) {
            snprintf(cand_name, sizeof cand_name, "%s", nm);
            snprintf(cand_url, sizeof cand_url, "%s", url);
            snprintf(cand_dig, sizeof cand_dig, "%s", dig);
            cand_sz = sz;
            if (is_setup) got_best = 2;
            else if (!got_best) got_best = 1;
        }
        p = oend;
    }
    if (got_best) {
        snprintf(asset_name, an, "%s", cand_name);
        snprintf(dl_url, dn, "%s", cand_url);
        *asset_size = cand_sz;
        const char *d = cand_dig;
        if (!strncmp(d, "sha256:", 7)) d += 7;
        if (strlen(d) == 64) snprintf(sha256, sn, "%s", d);
    }
    return 0;
}

/* ------------------------------------------------------------ WinHTTP transport */
#ifdef _WIN32
#define MAX_URL_LEN       2048

static int parse_https_url(const char *url, wchar_t *host, size_t hcap, INTERNET_PORT *port, wchar_t *path, size_t pcap) {
    if (strncmp(url, "https://", 8) != 0) return -1;
    const char *p = url + 8;
    const char *sl = strchr(p, '/');
    const char *host_end = sl ? sl : url + strlen(url);
    const char *col = NULL;
    for (const char *c = p; c < host_end; c++) if (*c == ':') col = c;
    char hbuf[256];
    size_t hlen = (size_t)((col ? col : host_end) - p);
    if (!hlen || hlen >= sizeof hbuf) return -1;
    memcpy(hbuf, p, hlen); hbuf[hlen] = 0;
    *port = col ? (INTERNET_PORT)atoi(col + 1) : INTERNET_DEFAULT_HTTPS_PORT;
    const char *pth = sl ? sl : "/";
    if (MultiByteToWideChar(CP_UTF8, 0, hbuf, -1, host, (int)hcap) <= 0) return -1;
    if (MultiByteToWideChar(CP_UTF8, 0, pth, -1, path, (int)pcap) <= 0) return -1;
    return 0;
}

static int http_get_to_buf_or_file(const char *start_url, sb_t *out_buf, FILE *out_file,
                                   uint64_t max_bytes, int track_progress, char *err, size_t errn) {
    char *url = calloc(1, MAX_URL_LEN);
    wchar_t *host = calloc(256, sizeof(wchar_t));
    wchar_t *path = calloc(MAX_URL_LEN, sizeof(wchar_t));
    if (!url || !host || !path) {
        free(url); free(host); free(path);
        snprintf(err, errn, "out of memory");
        return -1;
    }
    snprintf(url, MAX_URL_LEN, "%s", start_url);
    HINTERNET ses = WinHttpOpen(L"NetGuard-Updater/" NG_VERSION, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) {
        free(url); free(host); free(path);
        snprintf(err, errn, "WinHttpOpen failed (%lu)", GetLastError());
        return -1;
    }
    WinHttpSetTimeouts(ses, 10000, 15000, 15000, 30000);

    int rc = -1;
    for (int redir = 0; redir < 6; redir++) {
        INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
        if (parse_https_url(url, host, 256, &port, path, MAX_URL_LEN)) {
            snprintf(err, errn, "only HTTPS URLs are allowed");
            break;
        }
        HINTERNET con = WinHttpConnect(ses, host, port, 0);
        if (!con) { snprintf(err, errn, "connect failed (%lu)", GetLastError()); break; }
        HINTERNET req = WinHttpOpenRequest(con, L"GET", path, NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (!req) {
            snprintf(err, errn, "request failed (%lu)", GetLastError());
            WinHttpCloseHandle(con);
            break;
        }
        /* handle redirects manually so we keep enforcing https:// */
        DWORD redir_pol = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(req, WINHTTP_OPTION_REDIRECT_POLICY, &redir_pol, sizeof redir_pol);
        const wchar_t *hdrs = L"Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n";
        BOOL ok = WinHttpSendRequest(req, out_file ? L"Accept: */*\r\n" : hdrs, (DWORD)-1,
                                     WINHTTP_NO_REQUEST_DATA, 0, 0, 0)
                  && WinHttpReceiveResponse(req, NULL);
        if (!ok) {
            snprintf(err, errn, "network error (%lu)", GetLastError());
            WinHttpCloseHandle(req); WinHttpCloseHandle(con);
            break;
        }
        DWORD status = 0, slen = sizeof status;
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &slen, WINHTTP_NO_HEADER_INDEX);
        if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
            DWORD lsz = 0;
            WinHttpQueryHeaders(req, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                                WINHTTP_NO_OUTPUT_BUFFER, &lsz, WINHTTP_NO_HEADER_INDEX);
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || lsz == 0) {
                snprintf(err, errn, "redirect without Location header (HTTP %lu)", status);
                WinHttpCloseHandle(req); WinHttpCloseHandle(con);
                break;
            }
            if (lsz / sizeof(wchar_t) >= MAX_URL_LEN) {
                snprintf(err, errn, "redirect URL too long (%lu bytes)", lsz);
                WinHttpCloseHandle(req); WinHttpCloseHandle(con);
                break;
            }
            wchar_t *wloc = calloc(1, lsz + sizeof(wchar_t));
            if (!wloc || !WinHttpQueryHeaders(req, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                                              wloc, &lsz, WINHTTP_NO_HEADER_INDEX)) {
                free(wloc);
                snprintf(err, errn, "failed to read redirect Location header");
                WinHttpCloseHandle(req); WinHttpCloseHandle(con);
                break;
            }
            WideCharToMultiByte(CP_UTF8, 0, wloc, -1, url, MAX_URL_LEN, NULL, NULL);
            free(wloc);
            WinHttpCloseHandle(req); WinHttpCloseHandle(con);
            continue;
        }
        if (status != 200) {
            snprintf(err, errn, "HTTP %lu from server", status);
            WinHttpCloseHandle(req); WinHttpCloseHandle(con);
            break;
        }
        if (track_progress) {
            DWORD cl = 0, clen = sizeof cl;
            if (WinHttpQueryHeaders(req, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &cl, &clen, WINHTTP_NO_HEADER_INDEX) && cl > 0) {
                ng_mutex_lock(&g_lk); g_total_bytes = cl; ng_mutex_unlock(&g_lk);
            }
        }
        char buf[32768];
        uint64_t total = 0;
        int read_err = 0;
        for (;;) {
            DWORD avail = 0, got = 0;
            if (!WinHttpQueryDataAvailable(req, &avail)) { read_err = 1; break; }
            if (avail == 0) break;
            DWORD to_read = avail < sizeof buf ? avail : (DWORD)sizeof buf;
            if (!WinHttpReadData(req, buf, to_read, &got)) { read_err = 1; break; }
            if (got == 0) break;
            total += got;
            if (total > max_bytes) {
                snprintf(err, errn, "download exceeds size limit");
                read_err = 2;
                break;
            }
            if (out_buf) sb_putn(out_buf, buf, got);
            if (out_file && fwrite(buf, 1, got, out_file) != got) {
                snprintf(err, errn, "disk write failed");
                read_err = 2;
                break;
            }
            if (track_progress) {
                ng_mutex_lock(&g_lk); g_done_bytes = total; ng_mutex_unlock(&g_lk);
            }
        }
        WinHttpCloseHandle(req);
        WinHttpCloseHandle(con);
        if (!read_err) rc = 0;
        else if (read_err == 1) snprintf(err, errn, "download interrupted (%lu)", GetLastError());
        break;
    }
    WinHttpCloseHandle(ses);
    free(url); free(host); free(path);
    return rc;
}

static int file_sha256(const char *path, char hex[65]) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    if (!CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) { fclose(f); return -1; }
    if (!CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) {
        CryptReleaseContext(prov, 0); fclose(f); return -1;
    }
    unsigned char buf[65536];
    size_t n;
    int ok = 1;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) {
        if (!CryptHashData(hash, buf, (DWORD)n, 0)) { ok = 0; break; }
    }
    fclose(f);
    DWORD hlen = 32;
    unsigned char dig[32];
    if (ok && CryptGetHashParam(hash, HP_HASHVAL, dig, &hlen, 0) && hlen == 32) {
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            hex[i * 2]     = hx[dig[i] >> 4];
            hex[i * 2 + 1] = hx[dig[i] & 0xF];
        }
        hex[64] = 0;
    } else ok = 0;
    CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    return ok ? 0 : -1;
}

static int check_authenticode(const char *path) {
    wchar_t wpath[400];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, 400);
    WINTRUST_FILE_INFO fi; memset(&fi, 0, sizeof fi);
    fi.cbStruct = sizeof fi;
    fi.pcwszFilePath = wpath;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd; memset(&wd, 0, sizeof wd);
    wd.cbStruct = sizeof wd;
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    LONG r = WinVerifyTrust(NULL, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &wd);
    return r == ERROR_SUCCESS ? 1 : 0;
}

static int launch_installer(const char *path, char *err, size_t errn) {
    wchar_t wcmd[600], wpath[400];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, 400);
    _snwprintf(wcmd, 600, L"\"%ls\" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART", wpath);
    STARTUPINFOW si; memset(&si, 0, sizeof si); si.cb = sizeof si;
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, wcmd, NULL, NULL, FALSE, CREATE_NO_WINDOW | DETACHED_PROCESS,
                        NULL, NULL, &si, &pi)) {
        snprintf(err, errn, "CreateProcess failed (%lu)", GetLastError());
        return -1;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
#endif

/* ------------------------------------------------------------ core actions */
static void do_install(void) {
#ifndef _WIN32
    ng_mutex_lock(&g_lk);
    g_state = UP_ERROR;
    snprintf(g_err, sizeof g_err, "automatic install is only available on Windows");
    ng_mutex_unlock(&g_lk);
    g_busy = 0;
    return;
#else
    char url[600], name[128], expect_sha[80], path[520], udir[380], err[300] = "";
    uint64_t sz = 0;
    ng_mutex_lock(&g_lk);
    snprintf(url, sizeof url, "%s", g_download_url);
    snprintf(name, sizeof name, "%s", g_asset_name[0] ? g_asset_name : "NetGuard-Setup.exe");
    snprintf(expect_sha, sizeof expect_sha, "%s", g_sha256);
    sz = g_total_bytes;
    g_state = UP_DOWNLOADING;
    g_done_bytes = 0;
    g_err[0] = 0;
    g_sig_checked = 0;
    g_signed = 0;
    ng_mutex_unlock(&g_lk);

    if (!url[0]) {
        ng_mutex_lock(&g_lk); g_state = UP_ERROR; snprintf(g_err, sizeof g_err, "no installer asset in release"); ng_mutex_unlock(&g_lk);
        g_busy = 0; return;
    }
    /* keep filename safe (no path separators) */
    for (char *c = name; *c; c++) if (*c == '/' || *c == '\\' || *c == ':' || *c == '"') *c = '_';

    snprintf(udir, sizeof udir, "%s\\update", g_data_dir[0] ? g_data_dir : ".");
    CreateDirectoryA(udir, NULL);
    snprintf(path, sizeof path, "%s\\%s", udir, name);

    ng_log(NG_LOG_INFO, "updater: downloading %s", url);
    FILE *f = fopen(path, "wb");
    if (!f) {
        ng_mutex_lock(&g_lk); g_state = UP_ERROR; snprintf(g_err, sizeof g_err, "cannot write update file"); ng_mutex_unlock(&g_lk);
        g_busy = 0; return;
    }
    int rc = http_get_to_buf_or_file(url, NULL, f, MAX_SETUP_BYTES, 1, err, sizeof err);
    fclose(f);
    if (rc) {
        DeleteFileA(path);
        ng_mutex_lock(&g_lk); g_state = UP_ERROR; snprintf(g_err, sizeof g_err, "%s", err[0] ? err : "download failed"); ng_mutex_unlock(&g_lk);
        ng_log(NG_LOG_WARN, "updater: download failed: %s", err);
        g_busy = 0; return;
    }

    ng_mutex_lock(&g_lk); g_state = UP_VERIFYING; ng_mutex_unlock(&g_lk);
    if (expect_sha[0]) {
        char got_sha[65] = "";
        if (file_sha256(path, got_sha)) {
            DeleteFileA(path);
            ng_mutex_lock(&g_lk); g_state = UP_ERROR; snprintf(g_err, sizeof g_err, "SHA-256 calculation failed"); ng_mutex_unlock(&g_lk);
            g_busy = 0; return;
        }
        if (_stricmp(got_sha, expect_sha) != 0) {
            DeleteFileA(path);
            ng_mutex_lock(&g_lk); g_state = UP_ERROR; snprintf(g_err, sizeof g_err, "SHA-256 checksum mismatch"); ng_mutex_unlock(&g_lk);
            ng_log(NG_LOG_ERROR, "updater: SHA-256 mismatch (expected %s, got %s)", expect_sha, got_sha);
            g_busy = 0; return;
        }
        ng_log(NG_LOG_INFO, "updater: SHA-256 verified OK");
    }
    (void)sz;
    int sig = check_authenticode(path);
    ng_mutex_lock(&g_lk);
    g_sig_checked = 1;
    g_signed = sig;
    g_state = UP_INSTALLING;
    ng_mutex_unlock(&g_lk);
    ng_log(NG_LOG_INFO, "updater: Authenticode signed=%s; launching %s", sig ? "yes" : "no", path);

    if (launch_installer(path, err, sizeof err)) {
        ng_mutex_lock(&g_lk); g_state = UP_ERROR; snprintf(g_err, sizeof g_err, "%s", err); ng_mutex_unlock(&g_lk);
        ng_log(NG_LOG_WARN, "updater: launch failed: %s", err);
    }
    g_busy = 0;
#endif
}

static void do_check(void) {
    char api_url[256];
    snprintf(api_url, sizeof api_url, "https://api.github.com/repos/%s/releases/latest", NG_UPDATE_REPO);

    ng_mutex_lock(&g_lk);
    g_state = UP_CHECKING;
    g_err[0] = 0;
    ng_mutex_unlock(&g_lk);

    sb_t body = { 0 };
    char err[300] = "";
#ifdef _WIN32
    int rc = http_get_to_buf_or_file(api_url, &body, NULL, MAX_API_BYTES, 0, err, sizeof err);
#else
    int rc = -1;
    snprintf(err, sizeof err, "update check is implemented on Windows (WinHTTP)");
#endif
    long long now = (long long)time(NULL);
    if (rc || !body.p || !body.n) {
        sb_free(&body);
        ng_mutex_lock(&g_lk);
        g_state = UP_ERROR;
        g_last_check = now;
        snprintf(g_err, sizeof g_err, "%s", err[0] ? err : "empty response");
        ng_mutex_unlock(&g_lk);
        ng_log(NG_LOG_WARN, "updater: check failed: %s", err);
        g_busy = 0;
        return;
    }

    char tag[48], hurl[300], aname[128], durl[600], sha[80];
    char *notes = calloc(1, MAX_NOTES_LEN);
    uint64_t sz = 0;
    int prc = parse_release_json(body.p, body.n, tag, sizeof tag, hurl, sizeof hurl,
                                 notes ? notes : err, notes ? MAX_NOTES_LEN : 1,
                                 aname, sizeof aname, durl, sizeof durl, sha, sizeof sha, &sz);
    sb_free(&body);
    if (prc || !tag[0]) {
        free(notes);
        ng_mutex_lock(&g_lk);
        g_state = UP_ERROR;
        g_last_check = now;
        snprintf(g_err, sizeof g_err, "could not parse GitHub release response");
        ng_mutex_unlock(&g_lk);
        g_busy = 0;
        return;
    }

    int cmp = update_ver_cmp(NG_VERSION, tag);
    int auto_install = 0;
    ng_mutex_lock(&g_lk);
    g_last_check = now;
    snprintf(g_latest, sizeof g_latest, "%s", tag);
    snprintf(g_html_url, sizeof g_html_url, "%s", hurl);
    snprintf(g_asset_name, sizeof g_asset_name, "%s", aname);
    snprintf(g_download_url, sizeof g_download_url, "%s", durl);
    snprintf(g_sha256, sizeof g_sha256, "%s", sha);
    snprintf(g_notes, sizeof g_notes, "%s", notes ? notes : "");
    g_total_bytes = sz;
    if (cmp < 0) {
        g_state = UP_AVAILABLE;
        auto_install = (!strcmp(g_mode, "auto") && g_download_url[0]);
        ng_log(NG_LOG_INFO, "updater: new release available: %s (current %s)", tag, NG_VERSION);
    } else {
        g_state = UP_UPTODATE;
    }
    ng_mutex_unlock(&g_lk);
    free(notes);

    if (auto_install) {
        do_install();
        return;
    }
    g_busy = 0;
}

static void check_thread(void *arg) { (void)arg; do_check(); }
static void install_thread(void *arg) { (void)arg; do_install(); }

static void worker_loop(void *arg) {
    (void)arg;
    /* Wait briefly after startup before the first background check */
    for (int i = 0; i < 15 && ng_running; i++) ng_sleep_ms(1000);
    while (ng_running) {
        int want = g_check_req;
        g_check_req = 0;
        int off;
        long long last;
        ng_mutex_lock(&g_lk);
        off = !strcmp(g_mode, "off");
        last = g_last_check;
        ng_mutex_unlock(&g_lk);
        long long now = (long long)time(NULL);
        if (!off && !g_busy && (want || last == 0 || now - last >= CHECK_INTERVAL_S)) {
            g_busy = 1;
            do_check();
        }
        for (int i = 0; i < 5 && ng_running && !g_check_req; i++) ng_sleep_ms(1000);
    }
}

/* ------------------------------------------------------------ public API */
void update_init(const char *data_dir) {
    init_lock();
    ng_mutex_lock(&g_lk);
    snprintf(g_data_dir, sizeof g_data_dir, "%s", data_dir ? data_dir : "");
    ng_mutex_unlock(&g_lk);
}

void update_set_mode(const char *mode) {
    init_lock();
    if (!mode) return;
    if (strcmp(mode, "off") && strcmp(mode, "notify") && strcmp(mode, "auto")) return;
    ng_mutex_lock(&g_lk);
    snprintf(g_mode, sizeof g_mode, "%s", mode);
    ng_mutex_unlock(&g_lk);
}

const char *update_get_mode(void) {
    init_lock();
    return g_mode;
}

void update_start_worker(void) {
    init_lock();
    ng_thread_start(worker_loop, NULL);
}

void update_check_now(void) {
    init_lock();
    if (g_busy) return;
    g_busy = 1;
    if (ng_thread_start(check_thread, NULL)) g_busy = 0;
}

int update_install_now(char *err, size_t errn) {
    init_lock();
    if (g_busy) { snprintf(err, errn, "updater is busy"); return -1; }
    ng_mutex_lock(&g_lk);
    int ok = g_download_url[0] != 0;
    ng_mutex_unlock(&g_lk);
    if (!ok) { snprintf(err, errn, "no update installer available (check for updates first)"); return -1; }
    g_busy = 1;
    if (ng_thread_start(install_thread, NULL)) {
        g_busy = 0;
        snprintf(err, errn, "failed to start installer thread");
        return -1;
    }
    return 0;
}

void update_json(sb_t *o) {
    init_lock();
    ng_mutex_lock(&g_lk);
    int avail = g_latest[0] && update_ver_cmp(NG_VERSION, g_latest) < 0;
    sb_printf(o, "{\"version\":\"%s\",\"repo\":\"%s\",\"mode\":\"%s\",\"state\":\"%s\","
                 "\"available\":%s,\"latest\":",
              NG_VERSION, NG_UPDATE_REPO, g_mode, state_name(g_state), avail ? "true" : "false");
    json_esc(o, g_latest);
    sb_printf(o, ",\"asset\":"); json_esc(o, g_asset_name);
    sb_printf(o, ",\"html_url\":"); json_esc(o, g_html_url[0] ? g_html_url : NG_RELEASE_URL);
    sb_printf(o, ",\"has_checksum\":%s,\"sig_checked\":%s,\"signed\":%s,"
                 "\"total_bytes\":%llu,\"done_bytes\":%llu,\"last_check\":%lld,\"notes\":",
              g_sha256[0] ? "true" : "false", g_sig_checked ? "true" : "false", g_signed ? "true" : "false",
              (unsigned long long)g_total_bytes, (unsigned long long)g_done_bytes, g_last_check);
    json_esc(o, g_notes);
    sb_printf(o, ",\"error\":"); json_esc(o, g_err);
    sb_printf(o, "}");
    ng_mutex_unlock(&g_lk);
}

void update_summary_json(sb_t *o) {
    init_lock();
    ng_mutex_lock(&g_lk);
    int avail = g_latest[0] && update_ver_cmp(NG_VERSION, g_latest) < 0;
    sb_printf(o, ",\"version\":\"%s\",\"update_mode\":\"%s\",\"update\":", NG_VERSION, g_mode);
    json_esc(o, avail ? g_latest : "");
    ng_mutex_unlock(&g_lk);
}
