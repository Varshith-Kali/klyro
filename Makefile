.PHONY: doctor lint test build verify clean

doctor:
	node bin/warden-doctor.mjs --mode=native

lint:
	npm run lint

test:
	npm test

build:
	npm run build

verify: lint test build
	npm run verify-all

clean:
	npm run clean
