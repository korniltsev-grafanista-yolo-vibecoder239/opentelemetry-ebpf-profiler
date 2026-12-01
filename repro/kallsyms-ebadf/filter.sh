#!/bin/bash
# Print the interesting records from a fdtrace.bt log: KSCLOSE records that do
# not come from os.(*File).Close (candidate foreign closes), and all
# CLOSE_EBADF, READ_EBADF and DUP_OVER records. Usage: filter.sh trace.log
awk '
function flush() { if (rec != "" && (kind != "KSCLOSE" || rec !~ /os\.\(\*file\)\.close/)) printf "%s\n", rec; rec=""; kind="" }
/^(KSCLOSE|CLOSE_EBADF|READ_EBADF|DUP_OVER) / { flush(); kind=$1; rec=$0; next }
/^TICK|^@|^Attached/ { flush(); next }
{ if (rec != "") rec = rec "\n" $0 }
END { flush() }
' "$1"
