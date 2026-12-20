"""Pure-Python core: it consumes Binary-Ninja-derived facts and never touches bytes.

The core takes the structured analysis a caller gathered from Binary Ninja (the RPC
endpoint-registration call sites and the named-object creation call sites, each with the
flag and security-descriptor operands resolved by a backward slice or value-set) and
produces one first-writer squattability map across both surfaces.  Nothing here imports
``binaryninja`` or reads a file; the adapter supplies every fact.
"""
