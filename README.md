# **DLL Injection**

**Цель:** рассмотреть процесс инъекции, реализовать защиту процесса от DLL-инъекции

У нас имеется:
1. Исходный код, который выполняет какую-либо работу
2. Псевдовирус .dll, который выводит на экран окно с сообщением "Boom!"
3. Программа, которая напрямую подгружает вирус в свой свой процесс
4. Программа-инъектор, скомпилированная как .exe
5. Программа-инъектор, скомпилированная как .dll
6. Программа для тестировани защиты от иньекции dll

Компиляция ( для комплиятора g++ ):
```bash
g++ -std=c++17 -Wall -g .\DLLInjectorAsProcess\Source.cpp -o .\DLLInjectorAsProcess.exe
g++ -std=c++17 -Wall -g -shared .\DllInjectorAsDll\Source.cpp -o .\DllInjectorAsDll.dll
g++ -std=c++17 -Wall -g .\TargetProcess\Source.cpp -o .\TargetProcess.exe
g++ -std=c++17 -Wall -g -shared .\VirusDLL\Source.cpp -o .\VirusDLL.dll
g++ -std=c++17 -Wall -g .\DLLLoader\Source.cpp -o .\DLLLoader.exe
g++ -std=c++17 -Wall -g -static -static-libgcc -static-libstdc++ .\ProtectedProcess\Source.cpp -o .\ProtectedProcess.exe
```

#### **Демонстрация работы:**
#### **Инъекция:**

1. Запуск процесса DLLLoader который напрямаю подгружает в себя вредоносную dll VirusDll.dll
(./pictures/dll_loader_test.PNG)

2. Простой запуск тестового процесса TargetProcess, куда будем внедрять dll ( просто счетчик дл тестирования )
(./pictures/run TargetProcess.PNG)

3. Внедряем в TargetProcess dll из DLLInjector, скомпилированного как .exe, счетчик продолжает работать, dll внедрена
(./pictures/success DLL injection as process.PNG)

4. Внедряем в TargetProcess dll из DLLInjector, скомпилированного как dll ( с помощью утилитв rundll32 запускаем dll и запускаем экспортируемую функцию HelperFunc), счетчик продолжает работать, dll внедрена
(./pictures/success DLL injection as dll.PNG)


#### **Защита от инъекции:**

1. Cначала запустим ProtectedProcess с флагом xakep, так процесс запуститься без защиты от инъекции и внедрим туда вредоносную dll
(./pictures/success DLL injection to unsafeProtectedProcess.PNG)

2. Теперь запустим ProtectedProcess без флагов, так он пересоздаст себя в защищенном исполнении и попробуем внедрить туда dll сначала как .exe
(./pictures/fail dll injection as exe to safe ProtectedProcess.PNG)

3. Теперь так же в защищенный процесс ProtectedProcess попытаемся внедрить dll, скомпелированную как .dll
(./pictures/fail dll injection as dll to safe ProtectedProcess.PNG)

В защищенный процесс ProctedProcess мы внедриться не смогли


