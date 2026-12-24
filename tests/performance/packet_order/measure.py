#!/usr/bin/env python3
"""Count the packets that leave MCR out of order, and the cost of each packet
in the workers (instructions, CPU time, context switches).
usage: order.py <label> <mcrd dir> <workers> <rounds>     (root)
4 streams, 40,000 packets at 20,000/s. The sender stays on one CPU, or moves
to another CPU every 20 packets."""
import json, os, random, shutil, socket, struct, subprocess, sys, tempfile, threading, time
label, bindir, workers, rounds = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
COUNT, RATE, STREAMS = 40000, 20000, 4
pid = os.getpid(); G, R, S = (f'{x}{pid}' for x in 'grs')
def sh(c): subprocess.run(c, shell=True, check=True)
def ns(n):
    f = open(f'/run/netns/{n}'); os.setns(f.fileno(), os.CLONE_NEWNET)
def trial(hop):
    tmp = tempfile.mkdtemp(); p = None
    try:
        for n in (G, R, S): sh(f'ip netns add {n}; ip -n {n} link set lo up')
        sh(f'ip -n {R} link add in0 type veth peer name src netns {G}; ip -n {R} link add out0 type veth peer name sink netns {S}')
        for n, d, a in ((G, 'src', '10.1.0.1'), (R, 'in0', '10.1.0.2'), (R, 'out0', '10.2.0.1'), (S, 'sink', '10.2.0.2')):
            sh(f'ip -n {n} addr add {a}/24 dev {d}; ip -n {n} link set {d} up')
        rules = [{'name': f'r{i}', 'input': {'interface': 'in0', 'group': f'239.1.0.{i+1}', 'port': 5000},
                  'outputs': [{'interface': 'out0', 'group': f'239.2.0.{i+1}', 'port': 5000}]} for i in range(STREAMS)]
        json.dump({'rules': rules}, open(f'{tmp}/c.json5', 'w'))
        p = subprocess.Popen(['ip', 'netns', 'exec', R, f'{bindir}/mcrd', 'supervisor', '--control-socket-path', f'{tmp}/s', '--num-workers', workers, '--config', f'{tmp}/c.json5'],
                             stdout=open(f'{tmp}/log', 'w'), stderr=subprocess.STDOUT)
        ns(S); rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); rx.setsockopt(1, 33, 1 << 27); rx.bind(('', 5000))
        for i in range(STREAMS): rx.setsockopt(0, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(f'239.2.0.{i+1}') + socket.inet_aton('10.2.0.2'))
        ns(G); tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); tx.setsockopt(0, socket.IP_MULTICAST_IF, socket.inet_aton('10.1.0.1')); tx.setsockopt(0, socket.IP_MULTICAST_TTL, 8)
        rx.settimeout(0.3); end = time.time() + 15       # until every stream relays
        for i in range(STREAMS):
            while time.time() < end:
                tx.sendto(struct.pack('!II', 99, 0), (f'239.1.0.{i+1}', 5000))
                try: rx.recv(99); break
                except socket.timeout: pass
        time.sleep(1.5); rx.setblocking(False)
        try:
            while True: rx.recv(99)
        except BlockingIOError: pass
        cpus = sorted(os.sched_getaffinity(0)); os.sched_setaffinity(0, {random.choice(cpus)})
        tree = set(); 
        for l in subprocess.run(['ip','netns','pids',R],capture_output=True,text=True).stdout.split():
            if 'worker' in open(f'/proc/{l}/cmdline').read(): tree.add(l)
        perf = subprocess.Popen(['perf','stat','-x,','-e','instructions,task-clock,context-switches','-p',','.join(tree)],stderr=subprocess.PIPE,text=True)
        time.sleep(0.4)
        t0 = time.perf_counter()
        for k in range(COUNT):
            if hop and k % 20 == 0: os.sched_setaffinity(0, {random.choice(cpus)})
            while time.perf_counter() < t0 + k / RATE: pass
            tx.sendto(struct.pack('!II', k % STREAMS, k), (f'239.1.0.{k % STREAMS + 1}', 5000))
        os.sched_setaffinity(0, cpus); rx.settimeout(0.5)
        got = late = 0; last = [-1] * STREAMS
        try:
            while True:
                s, k = struct.unpack('!II', rx.recv(99)); got += 1
                late += k < last[s]; last[s] = max(last[s], k)
        except socket.timeout: pass
        perf.send_signal(2); out = perf.communicate()[1]; tot = {}
        for l in out.splitlines():
            f = l.split(',')
            if len(f) > 2:
                try: v = float(f[0])
                except ValueError: continue
                k = 'ins' if 'instr' in f[2] else 'clk' if 'clock' in f[2] else 'cs'
                tot[k] = tot.get(k, 0) + v
        print(f"ins/pkt {tot.get('ins',0)/COUNT:7.0f}  cpu us/pkt {tot.get('clk',0)*1000/COUNT:5.1f}  switches/pkt {tot.get('cs',0)/COUNT:4.2f} ", end='')
        print(f'{label:22} {"moving" if hop else "one CPU":8} lost {COUNT-got:5}  out of order {late:5}', flush=True)
    finally:
        if p: p.terminate(); p.wait()
        shutil.rmtree(tmp)
        for n in (G, R, S): subprocess.run(f'ip netns del {n}', shell=True)
        ns_host()
host = open('/proc/self/ns/net')
def ns_host(): os.setns(host.fileno(), os.CLONE_NEWNET)
for _ in range(rounds):
    for hop in (False, True): trial(hop)
