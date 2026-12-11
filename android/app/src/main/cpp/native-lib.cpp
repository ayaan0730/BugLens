#include <jni.h>
#include <cstdlib>
#include <cstring>
#include <android/log.h>

// Button 3: real native crash (null pointer write -> SIGSEGV)
extern "C" JNIEXPORT void JNICALL
Java_com_buglens_app_MainActivity_crashNative(JNIEnv*, jobject) {
    volatile int* p = nullptr;
    *p = 42;
}

// Button 5: allocate memory and never free it
extern "C" JNIEXPORT void JNICALL
Java_com_buglens_app_MainActivity_eatMemoryNative(JNIEnv*, jobject, jint mb) {
    size_t size = (size_t) mb * 1024 * 1024;
    void* block = malloc(size);
    if (block) memset(block, 0xAB, size);   // touch every page so RAM is really used
    __android_log_print(ANDROID_LOG_WARN, "BugLensTest", "Allocated %d MB (never freed)", mb);
}