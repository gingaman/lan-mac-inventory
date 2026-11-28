CXX ?= c++
all: inventory

inventory: inventory.cpp
	$(CXX) -std=c++17 -Wall -Wextra -O2 -pthread inventory.cpp -o inventory

test: inventory
	./inventory --test
	python3 -m unittest discover -s tests -v

clean:
	rm -f inventory
