# Network Namespaces and Containers

MCR runs in a network namespace without changes. Each instance uses only the interfaces of its namespace, and has its own control socket, rules and protocol state.

Give each instance its own configuration file and its own socket path. A network namespace does not isolate the filesystem, so `mcrctl` can connect from the host to an instance in a namespace.

## One systemd service for each namespace

[`examples/mcrd-namespace.service`](../examples/mcrd-namespace.service) is a template unit. The instance name is the name of the namespace.

1. Install MCR and its user. See [Deployment](./GUIDE.md#deployment).

2. Install the template.

   ```bash
   sudo cp examples/mcrd-namespace.service /etc/systemd/system/mcrd@.service
   sudo systemctl daemon-reload
   ```

3. Create the namespace, and move its interfaces into it. The namespace must exist before the service starts, also after a boot.

   ```bash
   sudo ip netns add red
   sudo ip link set eth1 netns red
   sudo ip netns exec red ip link set lo up
   sudo ip netns exec red ip addr add 10.0.1.1/24 dev eth1
   sudo ip netns exec red ip link set eth1 up
   ```

4. Write the configuration in `/etc/mcr/red.json5`. Its interface names are the names in the namespace.

5. Start the instance and examine it.

   ```bash
   sudo systemctl enable --now mcrd@red
   sudo mcrctl --socket-path /run/mcr-red/mcrd.sock list-workers
   ```

Each instance has the runtime directory `/run/mcr-<namespace>`. Do not use one directory for two instances: systemd deletes it when one of them stops, and the other loses its socket.

## By hand

```bash
sudo ip netns exec red mcrd supervisor \
    --config /etc/mcr/red.json5 \
    --control-socket-path /tmp/mcrd-red.sock
```

## Containers

No container image or package repository has MCR. Build the package with `packaging/rpm/build.sh`, and copy it into an image:

```dockerfile
FROM registry.fedoraproject.org/fedora:44
COPY mcr.rpm /tmp/
RUN dnf -y install /tmp/mcr.rpm && rm /tmp/mcr.rpm
ENTRYPOINT ["/usr/bin/mcrd", "supervisor"]
CMD ["--config", "/etc/mcr/rules.json5", "--control-socket-path", "/run/mcr/mcrd.sock"]
```

```bash
podman run -d --name mcr \
    --cap-add NET_RAW \
    --security-opt seccomp=unconfined \
    --security-opt label=disable \
    --tmpfs /run/mcr \
    -v /etc/mcr/container.json5:/etc/mcr/rules.json5:ro \
    localhost/mcr
podman exec mcr mcrctl --socket-path /run/mcr/mcrd.sock list-workers
```

- **`seccomp` and `label`:** the workers need `io_uring`. The default seccomp profile of Podman and the SELinux policy of Fedora refuse it, and then the workers restart again and again. The two options remove these protections from the container. A seccomp profile and an SELinux policy that permit `io_uring` are safer.
- **`--tmpfs /run/mcr`:** the directory of the socket must exist.

These commands were tested with Podman on Fedora 44, not with Docker.

## Problems

| Symptom | Cause |
| :------ | :---- |
| `Interface not found` | The interface is not in the namespace. Examine `ip netns exec <namespace> ip link`. |
| `mcrctl` cannot connect | The path is wrong, or your user is not the user of the supervisor or root. |
| The status of a worker stays `Restarting` in a container | `io_uring` is not permitted. See [Containers](#containers). |

MCR does not use the multicast routing of the kernel. The sysctl `mc_forwarding` and `ip mroute` have no effect on it.

[Security Model](./SECURITY.md) describes the privileges.
