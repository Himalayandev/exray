#include <cstdio>

namespace {

int compute_checksum(const int* values, int count) {
    int acc = 0;
    for (int i = 0; i < count; ++i) {
        acc = (acc * 31 + values[i]) & 0x7FFFFFFF;
    }
    return acc;
}

}  // namespace

int main() {
    int series[32];
    int sum = 0;
    for (int i = 0; i < 32; ++i) {
        series[i] = i + 1;
        sum += series[i];
    }
    const int chk = compute_checksum(series, 32);

    std::printf("exray clean baseline sample\n");
    std::printf("series_sum=%d checksum=%d\n", sum, chk);
    return 0;
}
