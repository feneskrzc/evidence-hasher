#ifndef EH_DUPLICATES_H
#define EH_DUPLICATES_H

#include "eh_types.h"
#include "eh_walk.h"

/*
 * Group successfully hashed files with identical SHA-256 digests.
 * Groups with count >= 2 are reported in deterministic sorted order.
 */
bool eh_find_duplicates(const eh_file_list *list, eh_dup_report *out_report);
void eh_dup_report_free(eh_dup_report *report);

#endif /* EH_DUPLICATES_H */
