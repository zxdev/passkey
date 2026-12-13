<!-- markframe:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/hero.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/hero-light.svg"/><img src="./brand/readme/hero.svg" width="100%" alt="passkey -- Rolling shared-secret tokens for Go services."/></picture>
</p>

<p align="center">
  <a href="#cmd-wrapper"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-cmd-wrapper.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-cmd-wrapper-light.svg"/><img src="./brand/readme/nav-cmd-wrapper.svg" alt="CMD Wrapper"/></picture></a>&nbsp;
  <a href="#server-wrapper"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-server-wrapper.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-server-wrapper-light.svg"/><img src="./brand/readme/nav-server-wrapper.svg" alt="Server Wrapper"/></picture></a>&nbsp;
  <a href="#client-wrapper"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-client-wrapper.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-client-wrapper-light.svg"/><img src="./brand/readme/nav-client-wrapper.svg" alt="Client Wrapper"/></picture></a>&nbsp;
  <a href="example/"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-examples.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-examples-light.svg"/><img src="./brand/readme/nav-examples.svg" alt="Examples"/></picture></a>
</p>

<p align="center">
  <a href="#server-wrapper"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-drop-in-http-middleware.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-drop-in-http-middleware-light.svg"/><img src="./brand/readme/card-drop-in-http-middleware.svg" width="48.8%" alt="Drop-In HTTP Middleware"/></picture></a>&nbsp;
  <a href="#cmd-wrapper"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-generate-secrets-tokens.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-generate-secrets-tokens-light.svg"/><img src="./brand/readme/card-generate-secrets-tokens.svg" width="48.8%" alt="Generate Secrets &amp; Tokens"/></picture></a>
</p>

---
<!-- markframe:end -->

A simple authentication system for machine-to-machine communication utilizing a rolling interval based authentication code derived from a shared secret using the concept of RFC 4226 OTP standards.

<!-- markframe:block:passkey-flow:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/diagram-passkey-flow.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/diagram-passkey-flow-light.svg"/><img src="./brand/readme/diagram-passkey-flow.svg" width="100%" alt="MACHINE-TO-MACHINE ROLLING TOKEN FLOW -- SECRET → CLIENT / CLI → SERVER → HANDLER"/></picture>
</p>
<!-- markframe:block:passkey-flow:end -->

###  The ```passkey/cmd``` and ```passkey/example``` folders have working examples.

For a working client-server example ```go run example/server/main.go``` and then ```go run example/client/main.go``` in a different terminal.

<!-- markframe:block:sec-cmd:start -->
<a id="cmd-wrapper"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-cmd.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-cmd-light.svg"/><img src="./brand/readme/section-sec-cmd.svg" width="100%" alt="01 -- CMD Wrapper"/></picture>
</p>
<!-- markframe:block:sec-cmd:end -->

* **CMD wrapper** provides:
    * secret generation
    * code generation passkey generator for manual testing
        * ```go build cmd/pkgen.go``` is provided to obtain the current interval passkey 
        * token can be drived and utilized with curl from the shell via ```curl -H token:$(pkgen AW6TJVTYMAYJXLWFW2WWJ6D3Q5B2AY25) http://localhost:1455/demo```
    * install pkgen command line utility with ```sudo go build cmd/main.go -o /usr/local/bin/pkgen```

```golang
func main() {

	// configure secret
	var secret = os.Getenv("SECRET")
	if len(secret) == 0 && len(os.Args) > 1 {
		secret = os.Args[1]
	}

	// configure interval
	var interval time.Duration
	if n := os.Getenv("INTERVAL"); len(n) > 0 {
		i, _ := strconv.Atoi(n)
		interval = time.Duration(i) * time.Second
	}
	if interval == 0 && len(os.Args) > 2 {
		i, _ := strconv.Atoi(os.Args[2])
		interval = time.Duration(i) * time.Second
	}

	// configure passkey.CMD using the secret and interval and when
	// none are supplied a random secret will be generated
	pk := new(passkey.CMD)
	pk.Interval(&interval)
	current := pk.Current(secret)
	if len(secret) == 0 {
		fmt.Fprintln(os.Stdout, pk.Show())
		return
	}

	fmt.Fprintln(os.Stdout, current)
}
```
<!-- markframe:block:sec-server:start -->
<a id="server-wrapper"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-server.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-server-light.svg"/><img src="./brand/readme/section-sec-server.svg" width="100%" alt="02 -- Server Wrapper"/></picture>
</p>
<!-- markframe:block:sec-server:end -->

* **Server wrapper** provides:
    * HKey setting
    * IsValid middleware

```golang
func getRoot(w http.ResponseWriter, r *http.Request) {
	log.Println("got / request")
	w.Write([]byte("try /hello"))
}

func getHello(w http.ResponseWriter, r *http.Request) {
	log.Println("got /hello request")
	w.Write([]byte("Hello!"))
}

func main() {

	var pk passkey.NewServer((context.Background(),"PASSKEYXXBASE32XXSECRETXXEXAMPLE")

	router := http.NewServeMux()
	router.Handle("/", http.HandlerFunc(getRoot))
	router.Handle("/hello", pk.IsValid(http.HandlerFunc(getHello)))

	http.ListenAndServe(":8080", router)

}


```
<!-- markframe:block:sec-client:start -->
<a id="client-wrapper"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-client.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-client-light.svg"/><img src="./brand/readme/section-sec-client.svg" width="100%" alt="03 -- Client Wrapper"/></picture>
</p>
<!-- markframe:block:sec-client:end -->

* **Client wrapper** provides:
    * Token generation

```golang
func main() {

	var timeout = time.Second * 15
	var pk passkey.NewClient(context.Background(),"PASSKEYXXBASE32XXSECRETXXEXAMPLE")

    client := &http.Client{Timeout: timeout}
    req, _ := http.NewRequest("GET", "http://localhost:8080/hello", nil)
    pk.SetHeader(req)
    resp, err := client.Do(req)
    if err != nil {
        log.Println(err)
        return
    }
    if resp.StatusCode != 200 {
        log.Println("http:", resp.StatusCode)
        return
    }

    var buf bytes.Buffer
    buf.ReadFrom(resp.Body)
    log.Println(buf.String())

}
```

---

<div align="center">

<sub>Visual modules rendered with [markframe](https://github.com/grassclaw/markframe)</sub>

</div>