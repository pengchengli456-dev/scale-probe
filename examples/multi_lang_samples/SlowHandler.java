import java.util.List;
import java.util.regex.Pattern;

public class SlowHandler {
    public String formatMatches(List<String> items, List<String> allowed) {
        String result = "";
        for (String item : items) {
            Pattern p = Pattern.compile("^([a-zA-Z0-9]+)+$");
            if (allowed.contains(item) && p.matcher(item).matches()) {
                result += item + ",";
            }
        }
        return result;
    }
}
