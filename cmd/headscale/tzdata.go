package main

// The CLI shows times in the reader's zone (TZ); an image without zoneinfo
// would fall back to UTC without a word.
import _ "time/tzdata"
