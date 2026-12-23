package dev.veil.android;

interface IShellService {
    void destroy() = 16777114;
    String execCommand(String command) = 1;
    int getUid() = 2;
}
