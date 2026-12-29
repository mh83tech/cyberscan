// Opens the bundled start script in Terminal, so people can read every step and answer its question.
// The tool is first copied to ~/.cloakwatch/start: macOS may run a fresh download from a temporary, read-only path.
#include <CoreFoundation/CoreFoundation.h>
#include <limits.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int main(void) {
    char script[PATH_MAX];
    CFURLRef url = CFBundleCopyResourceURL(CFBundleGetMainBundle(), CFSTR("prepare"), CFSTR("sh"), NULL);
    if (!url || !CFURLGetFileSystemRepresentation(url, true, (UInt8 *)script, sizeof script)) return 1;
    char *args[] = {"/bin/sh", script, NULL};
    pid_t pid;
    int status = 1;
    if (posix_spawn(&pid, "/bin/sh", NULL, NULL, args, environ) == 0 && waitpid(pid, &status, 0) == pid &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0) return 0;
    CFUserNotificationDisplayAlert(0, kCFUserNotificationStopAlertLevel, NULL, NULL, NULL, CFSTR("Could not start"),
                                   CFSTR("The scan did not run. Nothing was changed on this Mac."), NULL, NULL, NULL, NULL);
    return 1;
}
