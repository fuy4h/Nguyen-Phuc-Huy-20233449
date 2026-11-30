CC = gcc
CFLAGS = -std=c99 -Wall -Wextra -Werror -Iinclude

SRCS = src/common.c src/des.c src/aes128.c src/modes.c
OBJS = $(SRCS:.c=.o)

TARGET = des_aes_demo
TEST_BIN = test_vectors

.PHONY: all clean test run

all: $(TARGET)

$(TARGET): src/main.o $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

$(TEST_BIN): tests/test_vectors.o $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

test: $(TEST_BIN)
	./$(TEST_BIN)

run: $(TARGET)
	./$(TARGET)

clean:
	rm -f src/*.o tests/*.o $(TARGET) $(TEST_BIN)
