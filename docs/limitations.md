# Limitations

Updated every milestone. At M0:

* **Only the foundation exists.** There are no accounts, collection, findings or attack paths yet. The navigation shows those sections as planned, with their milestone.
* **The static read-only guard is name-based.** It flags write-style method names and `getattr` with a constant. It can't see a name computed at runtime. That is why read-only is layered: the runtime SDK hook (L3) and the read-only credentials (L1/L2) arrive in M3, before any AWS call exists.
* **AWS mode will be verified against botocore Stubber data only.** There is no sandbox account (PLAN Q2), so the real-API behaviour of the adapter is not validated against a live account.
* **The policy evaluator will not model SCPs, RCPs, permission boundaries in detail, session policies or service-specific quirks** (PLAN §1.6). Where these matter, findings will carry lower confidence and say so.
* **Local deployment only.** There is no TLS, and it's meant for a single host. It isn't designed or tested for internet exposure.
* **Synthetic data only.** Demo and CI never touch a cloud account. All account IDs are AWS documentation examples.
* **Not a certification.** CloudScope makes no claim of exhaustive detection or compliance.
