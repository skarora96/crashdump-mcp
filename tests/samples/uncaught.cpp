#include <stdexcept>
#include <string>
static void load_config(const std::string &path) {
    throw std::runtime_error("config file missing: " + path);
}
int main() { load_config("/etc/app.conf"); return 0; }
