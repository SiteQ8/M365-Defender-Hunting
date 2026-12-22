# Contributing

Open an issue, or send a pull request with the query in the file it belongs to.

For each query write:

- what it finds, in one sentence
- the tables it reads
- the ATT&CK technique, when there is one that fits
- what the reader has to change before it runs

Then check four things:

- It filters on time in its first lines.
- Every column is in Microsoft's description of the table.
- You ran it on a tenant, and you say in the pull request when and over how many days.
- No real name, address, account or domain is left in it. Use `company.com` or a name that ends in `.example`.

An address or a file hash needs a source and a date beside it. Without them nobody can tell when it stopped being true.
