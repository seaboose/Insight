// A classroom machine accepts a small batch of samples.
extern "C" bool accepts(unsigned count) {
    return count >= 2 && count <= 5;
}
