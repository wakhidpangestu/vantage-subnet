import type { Metadata } from "next";
import { RoundVerifier } from "@/components/RoundVerifier";

export const metadata: Metadata = {
  title: "Check the payouts yourself · Vantage",
  description:
    "Recompute the miner weights of every public Vantage round in your own browser, from the validator's published observations.",
};

export default function VerifyPage() {
  return <RoundVerifier />;
}
