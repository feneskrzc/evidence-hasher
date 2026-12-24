#ifndef EH_CLI_H
#define EH_CLI_H

#include "eh_types.h"
#include "eh_walk.h"

void eh_config_init(eh_config *cfg);
void eh_config_free(eh_config *cfg);

/* Parse UTF-8 CLI arguments into `cfg`. Returns false on invalid usage. */
bool eh_cli_parse(int argc, char **argv, eh_config *cfg,
                  char *err_buf, size_t err_size);

/* Check that output/manifest file paths will not overwrite or contaminate source evidence */
bool eh_cli_check_output_safety(const eh_config *cfg,
                                char *err_buf, size_t err_size);

/* Check that output/manifest file IDs do not hard-link any discovered evidence file */
bool eh_cli_check_output_against_list(const eh_config *cfg,
                                      const eh_file_list *list,
                                      char *err_buf, size_t err_size);

void eh_cli_print_help(void);
void eh_cli_print_version(void);

#endif /* EH_CLI_H */
