import { install } from "./server";

// Runs when the first client module loads, before any screen asks for data.
if (typeof window !== "undefined") install();
