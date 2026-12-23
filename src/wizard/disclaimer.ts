/** IPFS Cybersecurity Lock experimental-protocol & key-custody disclaimer (GUI + server terminal stdout). */

export const IPFS_LOCK_WARNING_TITLE = "WARNING — Experimental Protocol & Key-Custody Disclaimer";

export const IPFS_LOCK_WARNING_BODY =
  "ElysiumX² IPFS Cybersecurity Lock is an experimental protocol. By enabling it, your domain is cryptographically anchored to your offline \u0060parental_root_private_key.py\u0060 file for the full validity term you select (up to 2 years). If \u0060parental_root_private_key.py\u0060 is lost, missing, corrupted, or deleted, your domain cannot be revalidated or re-anchored for an ElysiumX² Green Lock until the active certificate's expiration term (\u0060expires_at\u0060) naturally passes. Neither ElysiumX² nor its contributors are responsible for lost, missing, or deleted \u0060parental_root_private_key.py\u0060 files or any verification lockouts resulting from lost key custody.";

export const IPFS_LOCK_WARNING_TEXT = IPFS_LOCK_WARNING_TITLE + ": " + IPFS_LOCK_WARNING_BODY;

/** Print the exact warning banner to the server terminal stdout (even while the throwaway daemon runs). */
export function printIpfsLockWarningToStdout(out: (line: string) => void = (l) => process.stdout.write(l + "\n")): void {
  const bar = "=".repeat(100);
  out(bar);
  out(IPFS_LOCK_WARNING_TEXT);
  out(bar);
}
