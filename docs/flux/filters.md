# flux filters and presets

## Flag filters

Observation fields become `+field=value` predicates. Multiple flags **AND** together; comma-separated values **OR** within one flag. Use `+no<field>` to negate filter fields only (`+events` is a separate watch option, not a filter).

```bash
FX=/tmp/flux-fixtures
flux watch -r $FX/udp-basic.pcap +rcode=3 +views=src
flux watch -r $FX/edns-ede.pcap +ede=18 +qr=response +views=ede
```

## Presets and saved filters

```bash
flux watch -r $FX/udp-basic.pcap +preset=errors +views=rcode
flux watch -r $FX/udp-basic.pcap +filter=my-leaks +views=src
```

Saved filters live under `$XDG_CONFIG_HOME/cdt/flux/filters/` as YAML with `all` / `any` / `not` trees.

## Validate offline

```bash
flux validate path/to/filter.yaml
```

Invalid files print file, line, and field errors and exit non-zero.