# Serve a website on Mycoria with Docker Compose

This example puts a web server on Mycoria. [`compose.yaml`](compose.yaml) has two containers, which share one
network:

- `web` is the web server.
- `mycoria` is a router, which gives the web server an address on Mycoria.

```
visitor ── Mycoria ── [ mycoria + web ]
```

## Try it

You need Linux with Docker Engine 26 or later. In the folder of `compose.yaml`:

1. **Create the address of your website,** with your country code, or in the US with your state, such as
   `US-DC`. The command prints the address, which starts with `fd`:

   ```sh
   docker compose run --rm mycoria config generate DE
   ```

2. **Start both containers:**

   ```sh
   docker compose up -d
   ```

3. **Visit it:** open `http://[<address>]` on another device that
   [runs Mycoria](../../README.md#quick-start). The page shows the Mycoria address of that device as
   `RemoteAddr`.

## How it works

- **One network for both.** `network_mode: service:mycoria` puts the web server into the router's network. A
  request to the router's address on port 80 then reaches the web server.
- **No open port.** The file has no `ports`, so Docker publishes nothing to the Internet or your local network.
  Visitors come in through Mycoria.
- **The router decides who gets in.** It blocks every incoming connection that `services` does not allow.
  `public: true` lets in everyone on Mycoria.
- **The key is the address.** The router keeps its key in the volume `mycoria`. If you delete the volume, your
  website needs a new address.

## Use your own web server

Replace the image of `web`. Your web server must listen on IPv6, as Mycoria is an IPv6 network. If it uses
another port than 80, change `url` too. Then apply your changes:

```sh
docker compose up -d --force-recreate
```

**The web server can still reach the Internet** and the router's dashboard, as it shares the router's network.
So use only software that you trust.
