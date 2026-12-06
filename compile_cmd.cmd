@echo off
cd C:\Users\pc\Documents\deepseek-harness\default-workspace\security-log-analyzer
if exist out rmdir /s /q out
mkdir out
dir /s /B src\*.java > sources.txt
javac -d out "@sources.txt"