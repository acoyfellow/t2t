#!/bin/bash
cd "$(dirname "$0")"
restore() { for i in $(seq 1 20); do ./probe | grep -i airpods | grep DEFAULT_OUT | grep -q 'rate=48000' && break; sleep 0.5; done; for id in $(./probe | grep -i airpods | awk '{print $1}'); do ./unmute $id >/dev/null; done; }
restore
echo "[$2] pre: $(./probe | grep -i airpods | grep DEFAULT_OUT)" > run-$1.txt
./repro-$1 $2 >> run-$1.txt 2>&1 &
pid=$!
for i in $(seq 1 50); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
kill -9 $pid 2>/dev/null && echo "[$2] KILLED after 25s" >> run-$1.txt
restore; sleep 3; restore
echo "[$2] post-restore: $(./probe | grep -i airpods | grep DEFAULT_OUT)" >> run-$1.txt
