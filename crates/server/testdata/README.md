Test-only TLS material for the server's TLS tests. Do not use anywhere
else: the private key is public.

- `ca-cert.pem`: a throwaway CA the test client trusts (its key was not
  kept).
- `localhost-cert.pem`, `localhost-key.pem`: the server's certificate for
  `localhost` and `127.0.0.1`, signed by that CA, valid until 2126.
