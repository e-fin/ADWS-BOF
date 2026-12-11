# ADWS LDAP Beacon Object File

This repository is for a beacon object file that allos operators to query LDAP using Active Directory Web Services (ADWS).

All arguments are optional except `--query`. The BOF will auto-resolve what it can:

- **IP** — Automatically discovered via `DsGetDcNameA` if not provided. Specify with `--ip` if auto-discovery fails or you need a specific DC.
- **Domain** — Resolved from DC discovery if not provided.
- **Base DN** — Derived from the domain name (e.g. `lab.local` → `DC=lab,DC=local`) if not provided.
- **Credentials** — Uses the current access token if `--username` and `--password` are not provided.

Big shoutout to https://github.com/ZakiPedio/BridgeHead/. Was working on my own C implementation for ADWS, but ZakiPedio released a C++ library which I used heavily when creating this C implementation that was compatible with BOFs.

This is still very much a work in progress, i have a list of things at the bottom im looking to add. PRs welcome.

## Usage

```
beacon> adwsldapsearch
[-] Usage:
	adwsldapsearch --ip 10.0.0.1 --domain example.com --username user --password password --query (objectClass=user) --attrs sAMAccountName,description --dn DC=lab,DC=local
	
	Arguments:
		--ip			(OPTIONAL) IP address of server running ADWS, typically domain controller. Auto-resolved if omitted.
		--domain		(OPTIONAL) Domain name. Auto-resolved from DC discovery if omitted.
		--username		(OPTIONAL) Username to use for authentication, use --domain to specify user domain.
		--password		(OPTIONAL) Password to use for authentication.
		--query			LDAP Query, CNA handles spaces in arguments, dont need to use quotes.
		--attrs			(OPTIONAL) Attributes for LDAP query. Use * to return all attributes including nTSecurityDescriptor. 
		--dn            	(OPTIONAL) Search Base for the LDAP Query. Derived from domain name if omitted.
		
	Notes:
		- Do not wrap any arguments in quotes.
		- Arguments can be placed in any order.
		- Providing no username or password will use current access token.
		- Providing no IP, domain, or DN will auto-resolve from the environment.
```


## Example Usage

#### Minimal — auto-resolve everything

Only `--query` is required. DC IP, domain, base DN, and credentials are all auto-resolved from the environment.

```
beacon> adwsldapsearch --query (samaccountname=administrator) --attrs *
[+] received output:
[*] Found DC: 10.0.0.16 (domain: lab.local)
[*] Resolved BaseDN from domain: DC=lab,DC=local
[*] Target: 10.0.0.16 | Filter: (samaccountname=administrator) | Attributes: * | BaseDN: DC=lab,DC=local
```

#### All attributes with nTSecurityDescriptor (`--attrs *`)

Using `--attrs *` automatically includes `nTSecurityDescriptor` by adding the SD flags LDAP control to the request.

```
beacon> adwsldapsearch --ip 192.168.1.100 --domain lab.local --username administrator --password nicetry --query (&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=lab,DC=local)) --dn DC=lab,DC=local --attrs *
[+] received output:
--------------------
logonCount: 50
codePage: 0
objectCategory: CN=Person,CN=Schema,CN=Configuration,DC=lab,DC=local
description: Built-in account for administering the computer/domain
name: Administrator
objectClass: top, person, organizationalPerson, user
objectGUID: 4B2E7F70-8614-4EB5-88ED-BDA213DEFA50
memberOf: CN=Group Policy Creator Owners,CN=Users,DC=lab,DC=local, CN=Domain Admins,CN=Users,DC=lab,DC=local, CN=Enterprise Admins,CN=Users,DC=lab,DC=local
userAccountControl: 66048
primaryGroupID: 513
distinguishedName: CN=Administrator,CN=Users,DC=lab,DC=local
adminCount: 1
sAMAccountName: Administrator
objectSid: S-1-5-21-1063646002-3733688200-3763894859-500
nTSecurityDescriptor: AQAEnFQFAAAAAAAUAAAA...
--------------------
Retrieved 1 result
```

#### Specific attributes, auto-resolve DC IP

```
beacon> adwsldapsearch --domain lab.local --query (&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=Domain Admins,CN=Users,DC=lab,DC=local)) --dn DC=lab,DC=local --attrs sAMAccountName,objectSid
[+] received output:
--------------------
objectSid: S-1-5-21-1063646002-3733688200-3763894859-500
sAMAccountName: Administrator
--------------------
objectSid: S-1-5-21-1063646002-3733688200-3763894859-1106
sAMAccountName: domainuser1
--------------------
objectSid: S-1-5-21-1063646002-3733688200-3763894859-1111
sAMAccountName: labadmin
--------------------
Retrieved 3 results
```

## BOFHound Integration

Output is formatted for direct ingestion by [BOFHound](https://github.com/coffeegist/bofhound), which converts LDAP data into BloodHound-compatible JSON.

```bash
# 1. Save beacon output to a file
# 2. Run bofhound
bofhound -i adws_output.txt -o /data/

# 3. Import into BloodHound
# Upload the generated JSON files from /data/ into BloodHound
```

For best results with BloodHound, query with `--attrs *` to include all attributes and security descriptors.

## Building

### Windows (MSVC)

Requires Visual Studio Build Tools with the C++ workload. Open a **Developer Command Prompt** (or x64 Native Tools prompt) and run:

```
cd ADWS-BOF
nmake /f Makefile
```

Output: `x64\Release\adwsldap.x64.o`

### Linux (mingw cross-compilation)

Requires `mingw-w64` (`apt install mingw-w64` on Debian/Ubuntu):

```
cd ADWS-BOF
make -f Makefile.linux
```

Output: `x64/Release/adwsldap.x64.o`

The Linux build uses minimal flags matching the [Cobalt-Strike/bof_template](https://github.com/Cobalt-Strike/bof_template) reference and includes a `___chkstk_ms` assembly stub for stack probing on large frames.

## TODO

- [x] User specify dn
- [x] Authenticate with current access token
- [x] Auto resolve DC, domain, and base DN
- [x] `--attrs *` includes nTSecurityDescriptor (SD flags control)
- [x] BOFHound-compatible output format
- [ ] Test and implement features like configuring RBCD, etc
