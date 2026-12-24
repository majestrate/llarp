# LLARP key generator

requires:

* python3.7 or higher
* pynacl

usage:

```bash
./keygen.py --keyfile somekeyfile.private
```

This overwrites the keyfile with a new identity and prints the corresponding `.loki` address.
