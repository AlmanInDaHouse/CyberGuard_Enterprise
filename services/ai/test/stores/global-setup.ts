import type { TestProject } from "vitest/node";
import { type Stores, startStores } from "./helpers/backends.js";

declare module "vitest" {
  export interface ProvidedContext {
    stores: Stores;
  }
}

/** The stores once for the whole suite; each file takes them with `inject("stores")`. */
export default async function setup(project: TestProject): Promise<() => Promise<void>> {
  const { stores, stop } = await startStores();
  project.provide("stores", stores);
  return stop;
}
