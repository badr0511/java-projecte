if exist out rmdir /s /q out
mkdir out
dir /s /B src\*.java > sources.txt
javac -d out "@sources.txt"