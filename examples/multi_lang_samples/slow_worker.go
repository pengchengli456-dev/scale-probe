package worker

import (
	"regexp"
	"sort"
)

func FilterAndJoin(items []string, tags []string) string {
	result := ""
	for _, item := range items {
		re := regexp.MustCompile(`^([a-z]+)+$`)
		sort.Strings(tags)
		if re.MatchString(item) {
			result += item + ","
		}
	}
	return result
}
