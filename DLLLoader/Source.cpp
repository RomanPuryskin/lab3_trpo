
#include <Windows.h>
#include <winerror.h>

int main()
{
    // метод загружает dll в свой собственный процесс
    LoadLibraryW(L"VirusDLL.dll");
    return 0;
}