package main
import "fmt"

const x int64 = 10
const (
idKey = "id"
nameKey = "name"
)
const z = 20 * 10

func main() {
     var x2 []int
     x2 = append(x2, 4)
     fmt.Println(x2)
     y1 := []int{20, 30, 40}
     fmt.Println("y1:=")
     fmt.Println(y1)
     x2 = append(x2,y1...)
     fmt.Println(x2)
     fmt.Println("x2's length and capacity:")
     fmt.Println(x2, len(x2), cap(x2))
     
     fmt.Println(x2 == nil)
     fmt.Println(x2)
     var y = []int{10, 20, 30}
     fmt.Println(y)
     var x = [...]int{10, 20, 30}
     fmt.Println(x[2])
     a := "hello"
     //a := "goodbye"
     fmt.Println(a)
     fmt.Println(a)
     
//const y = "hello"
//fmt.Println(x)
//fmt.Println(y)
//x = x + 1 // this will not compile!
//y = "bye" // this will not compile!

//fmt.Println("Hello, World!")
}