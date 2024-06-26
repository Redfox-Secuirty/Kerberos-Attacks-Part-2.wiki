In our [previous blog post](https://redfoxsec.com/blog/attacking-kerberos-part-1/), we discussed the Kerberos authentication and authorization mechanism and a few of their exploits. We also discussed PAC’s significance and how it affects user authorization.

In this blog, we will dive deeper into PAC exploits and how attackers can use the PAC in different ways to escalate their privileges in a domain.
As we had seen earlier, the Privilege Attribute Certificate (PAC) contains all the authorization data for domain objects. It is embedded within the encrypted TGT, which the Authentication Server (AS) sends back to the user.

Let us now look at the journey of the PAC once it gets sent back to the user and what happens afterward.

# **Service Ticket**

When a user wants to access a service, the TGT containing the PAC is sent to the KDC. The KDC first verifies the PAC’s signature; if found valid, it copies the entire PAC from the TGT to the Service Ticket (ST) and re-signs it with the service session key. It is also signed with the krbtgt for verification by the KDC, as shown below. The KDC does not validate the PAC. It only validates the integrity of the TGT and issues the ST to the user.

![image](https://github.com/Redfox-Secuirty/Kerberos-Attacks-Part-2/assets/173128884/a74143de-6d6c-4e8c-ac7f-e351798d413f)

The user then sends the ST encrypted with the service session key to the service they need access. The server validates the ST by decrypting it with its session key and provides access to the user if found valid and with appropriate privileges. The server could also send the ST to KDC to validate the PAC.

## **Fake PAC Attack: MS14-068**

MS14-068 is a vulnerability in Microsoft’s Active Directory authentication system, discovered in November 2014. The vulnerability allows attackers to elevate their privileges on the network, giving them unauthorized access to sensitive information and allowing them to perform malicious actions.
The underlying issue was that the KDC accepted any cryptographic checksum to sign the PAC instead of HMAC, which uses a signature and a key. This meant that the PAC would still be accepted by the KDC even if it was signed using keyless algorithms such as MD5 or CRC32. This implied that anyone could modify and resign the PAC.

Even so, an attacker could not modify the PAC inside the TGT as it was encrypted with the krbtgt. The attacker could bypass this by requesting a PAC-less TGT from the KDC (in the AS-REQ) and then adding the MD5 signed modified (fake) PAC in the ‘enc-authorization-data’ field, which is an optional field in the TGS-REQ. The KDC then returns an ST containing the fake PAC to the user.

Let us look at the steps taken to perform this attack

![image](https://github.com/Redfox-Secuirty/Kerberos-Attacks-Part-2/assets/173128884/52c571f0-bc66-45e5-8c38-473f94d4a928)

1. The user requests a PAC-less TGT from the KDC by changing the value of the ‘include-pac’ field to false in the AS-REQ.

2. The user receives a TGT without a PAC from the KDC in the AS-REP

3. The user then attaches the fake PAC (signed with MD5) in the ‘enc-authorization-data field’ of the TGS-REQ and sends it to the KDC

4. The KDC copies the value of the fake PAC into the service ticket, signs it with the server key and sends it to the user in the TGS-REP

5. The user then uses this ST to gain access to the service as a privileged user

However, this vulnerability has been patched by Microsoft through the MS11-013 patch. Once this patch was implemented, the servers rejected any tickets that were not properly signed. The KDC was still vulnerable to keyless signatures.

Let us look at a modified version of the fake PAC attack, which can circumvent this fix

![image](https://github.com/Redfox-Secuirty/Kerberos-Attacks-Part-2/assets/173128884/13cee138-be28-4f6b-abf7-fd8b6c0457aa)

6. The user requests a PAC-less TGT from the KDC by changing the value of the ‘include-pac’ field to false in the AS-REQ.

7. The user receives a TGT without a PAC from the KDC in the AS-REP

8. The user then attaches the fake PAC (signed with MD5) in the ‘enc-authorization-data’ field of the TGS-REQ and sends it to the KDC. But, instead of the service it needs access to, it requests a service ticket for the krbtgt account in the first TGS-REQ

9. The KDC copies over the PAC to the service ticket and then signs it with the krbtgt hash since it was the service requested by the user and sends it to the user through the first TGS-REP. The PAC is resigned with the HMAC value of the server key, i.e. krbtgt. This now acts as a TGT since the krbtgt hash signs it.

10. Using this “TGT” containing the fake PAC, an attacker can now make a TGS-REQ to the service they want access to.

11. The KDC copies the properly signed fake PAC into the ST, signs it with the server key, and sends it back to the user in the TGS-REP.

12. The server accepts the ST since the PAC has been properly signed by the krbtgt key and grants access to the service.

**Diamond PAC**

This post-exploitation attack is an extension of the Fake PAC and the golden ticket attack. Instead of signing the fake PAC with an MD5 hash, the attacker signs it with the krbtgt hash. This attack can be used instead of a golden ticket attack simply because it is harder to detect over the network. The attack method is similar to MS14-068, but instead of signing the fake PAC with the MD5 hash in step 3, the attacker signs it with the HMAC hash of krbtgt and attaches it in the ‘enc-authorization-data’ field of the TGS-REQ, thus legitimizing the PAC.

Due to the November 2021 patch, it was no longer possible for users to request PAC-less TGT from the KDC. This led to the further evolution of the Diamond PAC attack into the Diamond Ticket attack.

**Diamond Ticket**

This is a simplified version of the Diamond PAC attack. It is similar to the golden ticket attack, but the main difference lies in the krbtgt key. While the golden ticket attack can be performed with any krbtgt hash, the diamond ticket attack exclusively requires the AES256 hash of the krbtgt. This is because the golden ticket attack forges a TGT from scratch, while the diamond ticket attack decrypts an existing TGT (signed with the HMAC-AES256 hash of the krbtgt), modifies the PAC and re-encrypts it.

Let us look at the Diamond Ticket attack in action

As mentioned earlier, this is a post-exploitation attack wherein the attacker already has access to the AES256 hash of the krbtgt
We will use mimikatz to obtain the krbtgt hash from the domain controller.

`lsadump::dcsync /user:krbtgt`

![image](https://github.com/Redfox-Secuirty/Kerberos-Attacks-Part-2/assets/173128884/17567b1d-bc73-4b5d-83d3-1b0422fce7c9)

We can confirm our privileges by accessing the C drive of the domain controller (DC). We can observe that the current user (van.helsing) cannot access the shared drive.

![image](https://github.com/Redfox-Secuirty/Kerberos-Attacks-Part-2/assets/173128884/6f940f32-495a-4b6e-9dda-4a39e1959e3a)

Now we will use rubeus to perform a diamond ticket attack to modify the PAC to be that of a domain admin (GODFATHER)

`.\Rubeus.exe diamond /domain:fox.local /user:van.helsing /password: '******'/dc:dc.fox.local /krbkey:4bdefab73b.......a1 /ticketuser:godfather /ptt`

We can verify this by checking the klist. Here we can see that we have obtained the session of the Domain Admin GODFATHER.

With the domain admin privileges, we can access the C drive of the domain controller.

![image](https://github.com/Redfox-Secuirty/Kerberos-Attacks-Part-2/assets/173128884/4a423bb6-56e0-4145-acf7-b30791b18a34)

### **TL;DR [Walkthrough](https://youtu.be/FZKl1ZftbLY)**

By partnering with Redfox Security, you’ll get the best security and technical skills to execute an effective and thorough penetration test. Our offensive security experts have years of experience assisting organizations in protecting their digital assets through [penetration testing services](https://redfoxsec.com/services/). To schedule a call with one of our technical specialists, call 1-800-917-0850 now.

[Redfox Security](https://redfoxsec.com/) is a diverse network of expert security consultants with a global mindset and a collaborative culture. We proudly deliver robust security solutions with a combination of data-driven, research-based, and manual testing methodologies.

“Join us on our journey of growth and development by signing up for our comprehensive [courses](https://training.redfoxsec.com/).”
