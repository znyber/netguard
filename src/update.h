/* update.h - GitHub Releases auto-updater (check / download / SHA-256 / Authenticode / silent install) */
#ifndef NG_UPDATE_H
#define NG_UPDATE_H
#include "common.h"

void update_init(const char *data_dir);
void update_set_mode(const char *mode);                 /* "notify" | "auto" | "off" */
const char *update_get_mode(void);
void update_start_worker(void);                         /* periodic background check */
void update_check_now(void);                            /* trigger async check immediately */
int  update_install_now(char *err, size_t errn);        /* trigger async download + verify + install */
void update_json(sb_t *o);                              /* full JSON for GET /api/update */
void update_summary_json(sb_t *o);                      /* compact fields appended inside /api/stats */
int  update_ver_cmp(const char *a, const char *b);      /* <0 if a<b, 0 if equal, >0 if a>b */

#endif
