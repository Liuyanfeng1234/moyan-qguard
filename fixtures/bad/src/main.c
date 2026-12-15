/* fixture: over-broad ability grant */
#include <sys/procmgr.h>
int main(void) {
    procmgr_ability(0, PROCMGR_AID_ROOT);
    return 0;
}
