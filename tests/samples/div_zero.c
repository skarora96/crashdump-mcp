static int average(int total, int count) { return total / count; }
int main(int argc, char **argv) { (void)argv; return average(100, argc - 1); }
