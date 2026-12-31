# The AI triage

The triage reads each new process start, connection and logon of a Windows computer, filters it, asks a hosted model several narrow questions about each act it has not rated in 30 days, and marks the event low, medium or high (ADR-0024, SPEC-038, SPEC-039). It changes no alert, closes nothing and orders nothing. **It is off as installed.** This document is for the operator of the server: the key that turns it on, the host's firewall, a version whose AI does not run, and the removal of the key. Commands run as root, in the directory that holds `docker-compose.yml` and `.env`.

## What runs

| Container | When | Networks | What it does |
|---|---|---|---|
| `ai-migrate` | At each start, with a key or none; it ends by itself | `data` | The schema `ai`, the periods of `.env`, the date of a removed key, and the deletion of what is past its end. |
| `ai` | With a key | `data`, `ai-link` | The reader. It reads the events and marks them. It has no route out of the host. |
| `ai-out` | With a key | `ai-link`, `ai-net` | The sender. It checks each filtered text again and sends it to the configured address. It has no route to a store, and is the one container that holds the vendor's key. |

`ai-link` is internal. `ai-net` has a route out of the host, and does not exist with no key. No container of the AI publishes a port.

Nothing else waits for these three. Detection, the alerts, the notices, the response and the dashboard start and go on whatever they do.

## Before it is turned on

This version's AI passed its evaluation on 2026-12-31, with the model `cloudflare/clef-2` at TensorX. It marked 113 of 125 attacks, where 113 were needed. Of 1,114 ordinary acts of one computer it marked 35 medium or high, 9 of them high. So a low mark clears nothing, and a high one can be ordinary use.

**Three things come first, and none is met yet.** Until they are, leave the triage's variables empty:

- **The vendor's word.** TensorX's terms forbid sending harmful code and make no exception for a defence, and the filtered text of an attack can still hold its command. TensorX has to say in writing that such a text may be sent to be classified.
- **The pace.** A new account of TensorX takes 60 requests a minute, and the sender can send 300. TensorX refuses what is over, the page *AI* then says that the vendor has not answered, and the events wait.
- **What the form says.** The form on which an admin turns the triage on says that CyberGuard has not read this vendor's terms. What they say is for the organisation to read first: the data stay in the European Economic Area or the United Kingdom, no text is kept, and none trains a model.

With another model the triage runs all the same, and the page says that it is not the one that was evaluated. Clef-flash, tried with the same questions, marked too much of the ordinary use.

## Turning it on

Two keys, in this order. With one alone nothing is read and nothing is sent.

1. **The operator's.** Set the triage's variables in `.env` ([configuration.md](configuration.md#the-ai-triage)): `CG_AI_TRIAGE_URL`, `CG_AI_TRIAGE_MODEL`, `CG_AI_TRIAGE_KEY` and, for a server with a private CA, `CG_AI_TRIAGE_CA_FILE`, whose file goes in `ai-ca/`. Leave the line `COMPOSE_PROFILES` as it is. Then set [the host's firewall](#the-hosts-firewall) and start:

   ```sh
   docker compose up -d
   ```

   `docker compose ps -a` then lists `ai` and `ai-out`, both healthy within a minute.
2. **The admin's.** An admin of each organisation turns the triage on, on the dashboard's page *AI*, with a code of their authenticator. A change of the address, of the model or of the kind of data that leaves turns it off until an admin confirms again.

`.env` holds the vendor's key in clear, as it holds the mail relay's password. `docker inspect` of `ai-out` shows it too, to root alone.

The sender checks its variables at its start. On one it refuses it ends with a line that names the variable and never its value, and Docker starts it again:

```text
cg-ai-out: fatal: CG_AI_TRIAGE_URL is empty, and there is a key
```

Read it with `docker compose logs --no-color --tail 20 ai-out`, correct `.env` and run `docker compose up -d` again.

In a version whose AI has not passed its evaluation, the sender looks at no variable: it ends with [that version's line](#a-version-whose-ai-has-not-passed-its-evaluation), whatever they say.

### Writing another key

When the vendor refuses the key, or when you change it, write the new one in `.env` and run both commands:

<!-- ai: another-key -->

```sh
docker compose up -d
docker compose restart ai
```

The first starts the sender again, with the new key. The second makes the reader try at once. After a refusal the reader tries one text each hour, and it cannot tell that the key is another, so without the second command the next try can take an hour. When the key is the same and the account has credit again, the second alone is enough. What waited is then asked, unless it arrived more than 24 hours ago, and no admin has to confirm anything.

### What `docker compose up --wait` answers

`docker compose up -d --wait` starts every service whatever the AI's containers do. When one of them has ended badly it then answers with a status other than 0 and that container's name, although the product runs. To wait for the product alone, after `docker compose up -d`:

```sh
docker compose up -d --wait --no-deps ingest api dashboard proxy
```

## A version whose AI has not passed its evaluation

Each version's AI is evaluated before it runs at a client's. A version whose AI has not passed is released all the same, with its AI off. With a key in `.env`, the sender then ends at each start with this line, and Docker starts it again, after a longer wait each time and in the end once a minute:

```text
cg-ai-out: fatal: this version's AI has not passed its evaluation: it has no record
```

The page *AI* says it too, no admin can turn the triage on, and the reader reads no event. Nothing in `.env` changes it: a later version whose AI has passed does. The triage then goes on by the same switch, from the moment that version starts.

The rest of the installation is not affected. To stop the restarts and the line, [remove the key](#removing-the-key) and read what that deletes, or leave them: they cost nothing.

## The host's firewall

The bundle sets no firewall rule of its own. With a key, `ai-out` has the only new route out of the host, through `ai-net`. Let that network reach the vendor's host and nothing else, so that a sender that was taken over can send nothing elsewhere. The best place is the filter that the server's traffic leaves by, when it filters by host name: allow the server the vendor's host on its port, over TCP.

On the host itself, Docker's own chain for such rules is `DOCKER-USER`, which filters by address. Take the network's subnet and the vendor's addresses:

```sh
docker network inspect --format '{{(index .IPAM.Config 0).Subnet}}' cyberguard-enterprise_ai-net
getent ahostsv4 <the vendor's host>
```

`cyberguard-enterprise` is the project's name, or what `COMPOSE_PROJECT_NAME` sets. Then, with `<subnet>`, each `<address>` and the address's port:

<!-- ai: firewall -->

```sh
iptables -I DOCKER-USER -s <subnet> -j DROP
iptables -I DOCKER-USER -s <subnet> -d <address> -p tcp --dport 443 -j RETURN
```

The second goes above the first: `-I` puts each at the top. Four things to know:

- **Names.** Docker answers the containers' name lookups. When the host's `/etc/resolv.conf` names a resolver that is not on the loopback, let the subnet reach it on port 53 too, over UDP and TCP.
- **They do not last.** A restart of the host loses them unless its own firewall service writes them. A vendor's addresses change without notice, and the triage then stops with *The vendor has not answered since* on the page *AI*. The subnet can change when `ai-net` is made again, after `docker compose down`.
- **The host itself.** `DOCKER-USER` sees what goes through the host and not what goes to it, the ports that other containers publish on it among them. The host's own rules on its input say what a container can reach there.
- **The sender's own port.** It is published nowhere. But the sender listens on every interface of its container, so a user of the host can reach it by the container's address, as they can reach every container of the stack. It takes only a text in the closed form that the filter writes, for the configured address and model, within its limits of 300 texts a minute and 12,000 an hour. Such a user can so spend the account's money up to those limits. They cannot read the key there, nor send words of their own.

The product's tests run these two rules, with containers in the place of the vendor's host and of any other, and never against a vendor's. Check them from the sender's container, once they are in place: the first line answers with a number, the second with `no`.

```sh
docker compose exec -T ai-out node -e "fetch(process.env.CG_AI_TRIAGE_URL,{signal:AbortSignal.timeout(5000)}).then(r=>console.log(r.status),()=>console.log('no'))"
docker compose exec -T ai-out node -e "fetch('https://github.com',{signal:AbortSignal.timeout(5000)}).then(r=>console.log(r.status),()=>console.log('no'))"
```

The first sends an empty request to the vendor, with no key and no data. A server with a private CA answers `no` here, since that command does not read `ai-ca/`.

## Removing the key

A container that runs does not stop because its key is gone from `.env`. So remove the two containers, empty the key and start the stack:

1. Stop and remove the two:

   <!-- ai: remove -->

   ```sh
   docker compose rm --stop --force ai ai-out
   ```

2. In `.env`, leave `CG_AI_TRIAGE_KEY=` empty. Withdraw the key in the vendor's account.
3. Start the stack:

   <!-- ai: remove-start -->

   ```sh
   docker compose up -d
   ```

**What the triage kept is deleted 30 days after that start**: the filtered texts, the answers, what their names stand for, the marks, and which computers had each act and when. What reaches the end of its own period sooner is deleted at that end. The page *AI* says the day, and two emails do, when a mail relay is configured: one at the removal and one 7 days before the deletion.

**To keep it,** put the key back and run `docker compose up -d` before that day. That start clears the date, and nothing kept is lost. After that day no start brings it back, with a key or without, nor does a backup made after the removal. One made before the removal does, for as long as each period allows, when it is restored with the key in `.env`. Restored without one, the 30 days begin at the restore.

The networks `ai-net` and `ai-link` stay, with no container on them, until `docker compose down`, or until `docker network rm cyberguard-enterprise_ai-net cyberguard-enterprise_ai-link`.

With the key emptied first and the two containers still there, `docker compose down` leaves them running. `docker compose --profile ai down` ends them.
