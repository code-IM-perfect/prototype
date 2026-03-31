import json
from qpss import testssl_scan

if __name__ == "__main__":
    import sys
    res = testssl_scan("google.com", 443)
    if res:
        print("PFS Curves length:", len(res.get("pfs_curves", [])))
        print("PFS Groups length:", len(res.get("pfs_dhe_groups", [])))
        print("Vulnerabilities length:", len(res.get("vulnerabilities", [])))
        print("Cert Trust length:", len(res.get("cert_trust", {})))
        print("Client Simulations:", len(res.get("client_simulations", {})))
        
        # also print first element to see
        if res.get("pfs_curves"):
            print("pfs_curves[0]:", res["pfs_curves"][0])
    else:
        print("Scan failed or returned None")
