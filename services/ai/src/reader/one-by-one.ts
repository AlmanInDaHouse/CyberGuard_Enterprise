/**
 * `work` on each of `items`, one after another. One that fails holds up no other, and its failure is
 * thrown at the end, for the loop to say and to try again. Two that fail in a row are a store that
 * does not answer: the rest are left for the next turn, and not waited for one by one.
 */
export async function oneByOne<T>(
  items: Iterable<T>,
  work: (item: T) => Promise<void>,
): Promise<void> {
  const failures: unknown[] = [];
  let inARow = 0;
  for (const item of items) {
    try {
      await work(item);
      inARow = 0;
    } catch (err) {
      failures.push(err);
      inARow += 1;
      if (inARow === 2) break;
    }
  }
  if (failures.length > 0) throw failures[0];
}
