// Malware scanner: checks files against the rules Apple ships on every Mac (XProtect), using the YARA library.
// usage: scan RULES < list of files, one per line.   Prints one line per event, tab separated:
//   ready <rules>   match <rule> <file>   unread <file>   done <files checked>
// Reads only. Never runs, changes or uploads a file.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <yara.h>

static int on_event(YR_SCAN_CONTEXT *context, int message, void *data, void *user) {
  (void) context;
  if (message == CALLBACK_MSG_RULE_MATCHING) printf("match\t%s\t%s\n", ((YR_RULE *) data)->identifier, (const char *) user);
  return CALLBACK_CONTINUE;
}

static void on_error(int level, const char *file, int line, const YR_RULE *rule, const char *text, void *user) {
  (void) file; (void) rule; (void) user;
  if (level == YARA_ERROR_LEVEL_ERROR) fprintf(stderr, "rules line %d: %s\n", line, text);
}

int main(int argc, char **argv) {
  YR_COMPILER *compiler = NULL;
  YR_RULES *rules = NULL;
  YR_RULE *rule;
  FILE *source;
  char *line = NULL;
  size_t room = 0;
  ssize_t length;
  long count = 0, checked = 0;

  if (argc != 2 || (source = fopen(argv[1], "r")) == NULL) { fprintf(stderr, "cannot open the rules\n"); return 2; }
  if (yr_initialize() != ERROR_SUCCESS || yr_compiler_create(&compiler) != ERROR_SUCCESS) return 2;
  yr_compiler_set_callback(compiler, on_error, NULL);
  if (yr_compiler_add_file(compiler, source, NULL, argv[1]) != 0 || yr_compiler_get_rules(compiler, &rules) != ERROR_SUCCESS) return 2;
  fclose(source);
  yr_compiler_destroy(compiler);
  yr_rules_foreach(rules, rule) count++;
  printf("ready\t%ld\n", count);
  while ((length = getline(&line, &room, stdin)) > 0) {
    if (line[length - 1] == '\n') line[length - 1] = 0;
    if (yr_rules_scan_file(rules, line, SCAN_FLAGS_FAST_MODE, on_event, line, 60) == ERROR_SUCCESS) checked++;
    else printf("unread\t%s\n", line);
    if (checked % 200 == 0) fflush(stdout);
  }
  printf("done\t%ld\n", checked);
  yr_rules_destroy(rules);
  yr_finalize();
  return 0;
}
