// Multi-language static scan example (TypeScript)
export function findCommonUsers(activeIds: string[], blockedIds: string[]): string[] {
  const emailRegex = /^([a-z0-9]+)+@corp\.io$/;
  let matched: string[] = [];
  for (const id of activeIds) {
    if (blockedIds.includes(id) && emailRegex.test(id)) {
      matched = [...matched, id];
    }
  }
  return matched;
}
