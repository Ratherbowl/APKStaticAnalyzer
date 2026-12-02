#!/usr/bin/env bash
set -m   # enable job control so `jobs`/`wait` reliably track background children

indir=$1
maxprocs=$2

if [ -z "$indir" ]; then
    echo "Usage: $0 <apk_dir> [max_parallel_procs]" >&2
    exit 1
fi

# Default to the number of CPU cores if maxprocs wasn't given.
if [ -z "$maxprocs" ]; then
    maxprocs=$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)
    echo "No max-procs given, defaulting to $maxprocs" >&2
fi

logdir=logs
[ ! -d "$logdir/$indir" ] && mkdir -p "$logdir/$indir"


# Uses bash's built-in `time` keyword rather than the external
# /usr/bin/time binary -- macOS ships BSD time, which doesn't support the
# GNU-only "-f" format flag ("illegal option"), and that failure happens
# before adf.sh ever runs. The builtin works identically on macOS and Linux.
run_one() {
    local f="$1"
    local base
    base=$(basename -- "$f")
    # Limit Tesseract to 1 thread per worker so 20 workers don't spawn 80 threads
    export OMP_THREAD_LIMIT=1
    {
        time bash ./adf_delete.sh "$f"
        time bash ./adf_health.sh "$f"
    } > "$logdir/${base}.log" 2>&1
}

for f in "$indir"/*.apk; do
    [ -e "$f" ] || continue
    while [ "$(jobs -rp | wc -l)" -ge "$maxprocs" ]; do
        sleep 1
    done
    echo "Starting: $(basename -- "$f")"
    run_one "$f" &
done

wait
echo "All jobs complete."